#!/usr/bin/env python3
"""allstar-ami-gate: an AMI proxy that lets dashboards poll an AllStarLink node
and, later, send it only the commands its config allows.

Dashboards log in to the gate with a gate-owned login. For each client the gate
opens its own session to Asterisk's AMI with the gate's upstream login, which
never leaves this process. Client messages are parsed, checked and re-emitted;
client bytes are never relayed upstream. Asterisk's replies and events are
relayed back unchanged, one whole message at a time.

Optionally ([node_stats]) the gate also sets the machine's figures on its
local nodes as rpt variables, over a session of its own. And optionally
([speak], [play]) it renders a short text, or picks a saved sound, and has a
local node play it on its own RF.
"""

from __future__ import annotations

import argparse
import asyncio
import configparser
import errno
import glob
import hmac
import ipaddress
import json
import logging
import math
import os
import re
import secrets
import select
import signal
import socket
import struct
import sys
import unicodedata
from dataclasses import dataclass, field
from typing import Literal, cast

GREETING = b"Asterisk Call Manager/5.0.0\r\n"
# Asterisk's manager reads each line into a 1025-byte buffer and drops longer
# ones, so a line the gate approved must fit well inside that.
MAX_LINE = 1000
MAX_MESSAGE = 8192
MAX_HEADERS = 64
STREAM_LIMIT = 4096
UPSTREAM_LIMIT = 1_000_000
UPSTREAM_TIMEOUT = 8.0
# A connection waiting to log in gets a short leash, so idle or chatty ones
# can't pile up.
LOGIN_DEADLINE = 30.0
MAX_MESSAGES_BEFORE_LOGIN = 5
# At most this many connections may wait to log in at once (Asterisk's own
# authlimit default), a backstop against many permitted sources at once.
MAX_WAITING_FOR_LOGIN = 50
# And at most this many from any one source, so a single permitted source can't
# hold every place and keep other dashboards out, while one that opens a few
# connections at once still gets them all.
MAX_WAITING_PER_SOURCE = 5
# Connections refused before the greeting are summarised once a period: the
# first from each source is logged at once, the rest only counted, so a flood
# can't drown out the lines that matter.
REFUSAL_PERIOD = 60.0
# Sources remembered per period. Past this, a flood from many addresses is only
# counted, so memory and the journal stay bounded.
MAX_REFUSAL_SOURCES = 1000
SUMMARY_SOURCES = 5
# How asyncio reports an accept that failed for want of file descriptors or
# memory. It retries a second later by itself, but logs a traceback for every
# attempt, so the gate counts these with its refusals instead.
ACCEPT_FAILURE_MESSAGE = "socket.accept() out of system resource"
ACCEPT_FAILURE_ERRNOS = frozenset({errno.EMFILE, errno.ENFILE, errno.ENOBUFS, errno.ENOMEM})
# TCP keepalive on dashboard and upstream connections: a host that vanished
# without closing is dropped after 60 s idle and 4 unanswered probes 15 s apart.
# Each is set only where the platform has the option.
KEEPALIVE_OPTIONS = (("TCP_KEEPIDLE", 60), ("TCP_KEEPINTVL", 15), ("TCP_KEEPCNT", 4))

# Read-only actions: status polls and session housekeeping change nothing on
# the node, so a read login may send them. Matched lower-cased, as Asterisk does.
PASS_ANY = frozenset({"ping", "logoff", "events", "rptstatus", "rptlocalnodes"})

LOGIN_NAME = re.compile(r"[A-Za-z0-9_.@-]+")
# An unknown key is named in an error only if it looks like a setting name. A
# secret written without its "=" is read as a key, so anything else is not quoted.
SETTING_NAME = re.compile(r"[a-z0-9_]{1,32}")
NOT_NAME_VALUE = "has a line that is not 'name = value'; is an '=' missing?"
GENERAL_KEYS = {
    "listen", "port", "upstream_host", "upstream_port", "upstream_username", "upstream_secret",
    "local_nodes", "club", "outside",
}
LOGIN_KEYS = {"secret", "permit", "mode"}
# Every secret in gate.conf.example starts with this. The example is public,
# so a gate left on one has a password anyone can read.
PLACEHOLDER_SECRET = "CHANGE-ME"

# app_rpt's ilink codes that take a target node, and the config section that
# enables each. With a target, a code missing here is refused whatever the
# config says; disconnect all (ilink 6, no target) is matched on its own.
LINK_CODES = {
    "3": "connect",
    "13": "connect_permanent",
    "2": "monitor",
    "12": "monitor_permanent",
    # 8 is local monitor and 18 its permanent form; one switch covers both, as
    # one covers disconnect's 1 and 11.
    "8": "local_monitor",
    "18": "local_monitor",
    "1": "disconnect",
    "11": "disconnect",
}
LINK_SECTIONS = frozenset(LINK_CODES.values())
DISCONNECT_ALL_SECTION = "disconnect_all"
DTMF_SECTION = "dtmf"
UPTIME_SECTION = "uptime"
STATUS_SECTION = "status"
RX_AUDIO_STATS_SECTION = "rx_audio_stats"
# Sections that are only switched on or off: they take no targets.
SWITCH_SECTIONS = frozenset(
    {DISCONNECT_ALL_SECTION, DTMF_SECTION, UPTIME_SECTION, STATUS_SECTION, RX_AUDIO_STATS_SECTION}
)
# Sections whose commands name no node, so they need no local_nodes.
NODELESS_SECTIONS = frozenset({UPTIME_SECTION, RX_AUDIO_STATS_SECTION})
UPTIME_COMMANDS = frozenset({"core show uptime", "core show uptime seconds"})
STATUS_COMMANDS = frozenset({"core show version"})
STATUS_NODE_COMMAND = re.compile(r"rpt l?stats ([0-9]+)")
# chan_usbradio's and chan_simpleusb's tune menu, item Y: one line of RX audio
# stats for the active device; it changes no setting. The drivers act on the
# first character only (Yfoo would run Y too) and lowercase y waits for input,
# so only the exact text passes.
RX_AUDIO_STATS_COMMANDS = frozenset({"radio tune menu-support Y", "susb tune menu-support Y"})
# A node number as ASL assigns them: no leading zero, at most seven digits,
# which covers EchoLink's 3xxxxxx. Every setting that takes node numbers, and
# what `targets = any` admits, uses this one form, so a zero-padded or oversized
# look-alike can't name, or fail to exclude, a node. ASCII digits only: \d and
# int() also accept other scripts' digits.
NODE_NUMBER = re.compile(r"[1-9][0-9]{0,6}")
LINK_COMMAND = re.compile(r"rpt cmd ([0-9]+) ilink ([0-9]+) ([0-9]+)")
DISCONNECT_ALL_COMMAND = re.compile(r"rpt cmd ([0-9]+) ilink 6")
# DTMF reaches the node's whole function table, ilink with any node included,
# so the section has no targets to check: turning it on trusts the write logins.
DTMF_COMMAND = re.compile(r"rpt fun ([0-9]+) ([0-9*#A-D]{1,32})")

# [node_stats]: not a filter rule but a job of the gate's own. Every interval
# it sets the machine's figures on each local node as rpt variables, in the
# format of supermon-ng's node status updater, so dashboards that read them
# from RptStatus need no updater script and no second command-capable login.
NODE_STATS_SECTION = "node_stats"
NODE_STATS_KEYS = {"enabled", "interval", "temp_unit"}
NODE_STATS_DEFAULT_INTERVAL = 300.0
# The figures change slowly and each round is one Command per node; more often
# than this only adds load on Asterisk.
NODE_STATS_MIN_INTERVAL = 30.0
# After a failure the session is retried after this, doubling up to the interval.
NODE_STATS_FIRST_RETRY = 1.0
# Where the figures come from. Module-level so the tests can point them at a fake tree.
PROC_UPTIME = "/proc/uptime"
HWMON_DIR = "/sys/class/hwmon"
THERMAL_DIR = "/sys/class/thermal"
CPU_HWMON_NAMES = frozenset({
    "coretemp", "k10temp", "zenpower", "cpu_thermal", "soc_thermal", "cpu-thermal", "scpi_sensors",
})
# Never read: the wrong sensor, and reading a drive's can wake it from standby.
SKIP_HWMON_NAMES = frozenset({"amdgpu", "nouveau", "nvidia", "radeon", "i915", "drivetemp", "nvme"})
CPU_LABEL_HINTS = ("cpu", "core", "package", "tctl", "tdie", "soc", "pck")
# The updater's colour bands for cpu_temp: (highest temperature, colour), by unit.
TEMP_BANDS = {"C": ((50, "lightgreen"), (60, "yellow")), "F": ((140, "lightgreen"), (158, "yellow"))}
TEMP_HOT = "#fa4c2d"

# The gate's own commands: sent as `Action: Command` like any other, so a gate
# without them, or Asterisk itself, answers with its ordinary error. They are
# never forwarded; what they do reaches Asterisk as `rpt localplay`, which plays
# on the node's own RF and is not sent to its links.
PLAY_SECTION = "play"
SPEAK_SECTION = "speak"
# The probe: what the login is offered. It only tells, so any login may ask, and
# like the polls it is not logged.
FEATURES_COMMAND = "gate features"
OWN_SECTIONS = frozenset({PLAY_SECTION, SPEAK_SECTION})
PLAY_KEYS = {"enabled", "folder"}
SOUNDS_COMMAND = re.compile(r"gate sounds ([0-9]+)")
PLAY_COMMAND = re.compile(r"gate play ([0-9]+) (\S+)")
# No "/" or ".", so a name can't leave the folder or pick an extension.
SOUND_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}")
# What Asterisk can play by name, as its file formats spell their extensions.
SOUND_EXTENSIONS = frozenset({"alaw", "al", "g722", "gsm", "sln", "sln16", "ul", "ulaw", "wav"})
# A folder Asterisk will be told to play from. The CLI splits a command at
# spaces and gives quotes and backslashes a meaning, and app_rpt keeps 400
# characters of the path, so only a plain, short one is taken.
SOUND_FOLDER = re.compile(r"(?:/[A-Za-z0-9_-][A-Za-z0-9_.-]*)+")
MAX_FOLDER = 200

SPEAK_KEYS = {"enabled", "folder", "command", "sox", "max_chars"}
# Two steps, because rendering can take a minute and only the dashboard can tell
# when the node is unkeyed: render answers with an id, speak plays it at once.
RENDER_COMMAND = re.compile(r"gate render ([0-9]+) (.+)")
SPEAK_COMMAND = re.compile(r"gate speak ([0-9]+) (\S+)")
# The unit's RuntimeDirectory: the one place the gate can write that Asterisk can read.
SPEAK_FOLDER = "/run/allstar-ami-gate"
# The speech engine and voice of asl3-tts 3.0 and later. `--output_file -` writes the WAV to stdout. Its
# library, onnxruntime, collects usage data for Microsoft unless ORT_DISABLE_TELEMETRY is set.
SPEAK_PROGRAM = (
    "/usr/bin/env ORT_DISABLE_TELEMETRY=1 PYTHONPATH=/usr/lib/asl3-tts/python /usr/bin/python3 -m piper_tts"
    " --model /var/lib/piper-tts/en_US-kristin-medium.onnx --output_file -"
)
SPEAK_SOX = "/usr/bin/sox"
# WAV in, 8 kHz mono mu-law out, which Asterisk plays as a .ul file.
SOX_ARGS = ("-t", "wav", "-", "-r", "8000", "-c", "1", "-t", "ul", "-")
MULAW_RATE = 8000
MAX_SPEECH_SECONDS = 60
# The WAV that comes before it: up to 48 kHz 16-bit stereo, and a header.
MAX_WAV = MAX_SPEECH_SECONDS * 48000 * 4 + 4096
SPEAK_DEFAULT_CHARS = 300
# So that the command's line fits in MAX_LINE bytes, a seven-digit node and all,
# even if every letter is accented (two bytes each).
SPEAK_MOST_CHARS = 480
# Spoken besides letters and ASCII digits. Left out on purpose: anything a speech
# program might read as markup (< > [ ] { } | \\ ` = * _ ~ ^).
SPEAK_PUNCTUATION = frozenset(" .,;:!?'\"()-/&%+#@$\u00b0\u2013\u2014\u2018\u2019\u201c\u201d\u2026")
# All the environment a speech program gets.
PROGRAM_ENV = {"PATH": "/usr/bin:/bin", "LANG": "C.UTF-8"}
# For both programs together. A small node takes many seconds to load a voice.
RENDER_TIMEOUT = 60.0
# A rendered text can be spoken for this long, and its file is kept as long again
# once it is: app_rpt opens it only when it starts playing, which a node set to
# hold its announcements puts off until it is unkeyed.
SPEAK_KEEP = 600.0
# So that many files, spoken or not and at most 60 seconds each, is all a node can
# hold on disk. Texts nobody speaks may take only a few of those places.
MAX_KEPT_PER_NODE = 20
MAX_UNSPOKEN_PER_NODE = 5
RENDERED_FILE = re.compile(r"speak-[0-9]+-[0-9a-f]{16}\.ul")
# How much of a failing program's complaint is kept for the log.
MAX_COMPLAINT = 2000

RESPONSE_SUCCESS = re.compile(rb"(?im)^response:\s*success\s*$")

log = logging.getLogger("allstar-ami-gate")


def quote_for_log(value: str) -> str:
    """Quote a value for a log line so client text can't forge other fields."""
    return json.dumps(value)


Mode = Literal["read", "write"]
IpNetwork = ipaddress.IPv4Network | ipaddress.IPv6Network
IpAddress = ipaddress.IPv4Address | ipaddress.IPv6Address


class ConfigError(Exception):
    """The config file is unusable. The message never quotes a secret."""


@dataclass(frozen=True)
class Login:
    """A gate-owned login a dashboard uses."""

    name: str
    secret: str
    permit: tuple[IpNetwork, ...]
    mode: Mode

    def permits(self, source: IpAddress) -> bool:
        """True if `source` is inside one of this login's permitted networks."""
        return any(source.version == net.version and source in net for net in self.permit)


@dataclass(frozen=True)
class Targets:
    """A link section's targets: listed nodes, or any node, less the excluded ones."""

    nodes: frozenset[str] = frozenset()
    any_node: bool = False
    exclude: frozenset[str] = frozenset()

    @property
    def empty(self) -> bool:
        """True if no node at all may be named: no listed node and no `any`."""
        return not (self.nodes or self.any_node)

    def refusal(self, section: str, target: str) -> str | None:
        """Why `target` may not be named in `section`, or None if it may."""
        if target in self.exclude:
            return f"{target} is excluded from {section} targets"
        if target in self.nodes or (self.any_node and NODE_NUMBER.fullmatch(target)):
            return None
        return f"{target} is not in {section} targets"


@dataclass(frozen=True)
class Config:
    """The parsed, validated gate config."""

    listen: str
    port: int
    upstream_host: str
    upstream_port: int
    upstream_username: str
    upstream_secret: str = field(repr=False)
    logins: dict[str, Login] = field(default_factory=dict)
    local_nodes: frozenset[str] = frozenset()
    # Every action section that is on, link and switch sections alike.
    enabled: frozenset[str] = frozenset()
    # Exactly the enabled link sections appear here, each with its Targets
    # (listed nodes, any, exclude), so a link section in `enabled` always has an entry.
    link_targets: dict[str, Targets] = field(default_factory=dict)
    # None when [node_stats] is off.
    node_stats: NodeStats | None = None
    # [play]'s folder and [speak]'s settings, if the section is there at all;
    # `enabled` says whether it is on.
    sound_folder: str = ""
    speak: Speak | None = None


@dataclass(frozen=True)
class NodeStats:
    """[node_stats] when it is on: how often to publish, and the temperature unit."""

    interval: float
    temp_unit: Literal["C", "F"]


@dataclass(frozen=True)
class Speak:
    """[speak]'s settings: how a text becomes a sound file, and where the file goes."""

    folder: str
    # Reads the text on stdin and writes a WAV to stdout. Run directly, never through a shell.
    command: tuple[str, ...]
    sox: str
    max_chars: int

    def problem(self) -> str | None:
        """Why no text can be rendered right now, or None. Looked up each time: a package may come or go."""
        for program in (self.command[0], self.sox):
            if not (os.path.isfile(program) and os.access(program, os.X_OK)):
                return f"{program} can't be run"
        for word in self.command[1:]:
            # The voice file, most likely. Without it the program starts and then fails.
            if word.startswith("/") and not os.access(word, os.R_OK):
                return f"{word} can't be read"
        if not (os.path.isdir(self.folder) and os.access(self.folder, os.W_OK | os.X_OK)):
            return f"the gate can't write in {self.folder}"
        return None


def _port(section: str, key: str, value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise ConfigError(f"[{section}] {key}: not a port number") from None
    if not 0 <= port <= 65535:
        raise ConfigError(f"[{section}] {key}: not a port number")
    return port


class _GateParser(configparser.ConfigParser):
    """A ConfigParser that remembers which keys were not written as setting names.

    configparser lower-cases every key, so a mixed-case secret written without
    its "=" would otherwise pass for a setting name and be quoted in an error.
    """

    def __init__(self, inline_comments: bool) -> None:
        """With `inline_comments`, " ; note" after a value is dropped."""
        self.unquotable: set[str] = set()
        super().__init__(
            interpolation=None,
            strict=True,
            empty_lines_in_values=False,
            inline_comment_prefixes=(";",) if inline_comments else None,
        )

    def optionxform(self, optionstr: str) -> str:
        key = optionstr.lower()
        if not SETTING_NAME.fullmatch(optionstr):
            self.unquotable.add(key)
        return key


def _quotable(parser: configparser.RawConfigParser, key: str) -> bool:
    """True if `key` was written as a setting name, so an error may name it."""
    unquotable = parser.unquotable if isinstance(parser, _GateParser) else set()
    return key not in unquotable and SETTING_NAME.fullmatch(key) is not None


def _safe_parse_error(exc: configparser.Error, parser: configparser.RawConfigParser) -> str:
    """Describe a configparser error without quoting the line, which may hold a secret."""
    if isinstance(exc, configparser.MissingSectionHeaderError):
        return f"line {exc.lineno} comes before any [section]"
    if isinstance(exc, configparser.ParsingError):
        lines = ", ".join(str(lineno) for lineno, _ in exc.errors)
        return f"line {lines}: not 'name = value'"
    if isinstance(exc, configparser.DuplicateOptionError):
        if not _quotable(parser, exc.option):
            return f"[{exc.section}] {NOT_NAME_VALUE} (line {exc.lineno})"
        return f"[{exc.section}] {exc.option} is set twice (line {exc.lineno})"
    if isinstance(exc, configparser.DuplicateSectionError):
        return f"[{exc.section}] appears twice (line {exc.lineno})"
    return f"unreadable ({type(exc).__name__})"


def _read_config_file(path: str) -> str:
    """The config file's text, read once per load so both parses see the same file."""
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read()
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{path} is not UTF-8") from None


def _parse_ini(text: str, path: str, inline_comments: bool) -> configparser.ConfigParser:
    """Parse the file's text; with `inline_comments`, " ; note" after a value is dropped."""
    parser = _GateParser(inline_comments)
    try:
        parser.read_string(text, source=path)
    except configparser.Error as exc:
        raise ConfigError(_safe_parse_error(exc, parser)) from None
    return parser


def _refuse_multiline_values(parser: configparser.ConfigParser) -> None:
    """Refuse any value that runs over more than one line, quoting none of it.

    configparser joins an indented line onto the setting above it. Such a line
    is often a secret wrapped or pasted in the wrong place, and a later error
    that quotes the value (or a bind error on `listen`) would put it in the journal.
    """
    # Raw values, before any strip: "permit =" with the address on the next line
    # starts with a newline. DEFAULT first, so a value it lends every section is
    # reported once, under its own name.
    for section in (parser.default_section, *parser.sections()):
        for key, value in parser.items(section, raw=True):
            if "\n" not in value:
                continue
            if not _quotable(parser, key):
                raise ConfigError(f"[{section}] {NOT_NAME_VALUE}")
            raise ConfigError(f"[{section}] {key} runs over more than one line; put it on one line")


def _refuse_comments_after_secrets(parsed: configparser.ConfigParser, raw: configparser.ConfigParser) -> None:
    """Refuse a secret that a " ; comment" would cut short.

    A secret copied from somewhere that allows " ;" inside it would otherwise
    lose its tail without a word, leaving a shorter secret than the sysop meant.
    """
    for section in parsed.sections():
        for key in ("secret", "upstream_secret"):
            if parsed.has_option(section, key) and parsed[section][key] != raw[section][key]:
                raise ConfigError(
                    f"[{section}] {key}: a ' ;' comment follows the value; put comments on their own line"
                    " (a secret can't contain ' ;')"
                )


def _refuse_control_characters(section: str, key: str, value: str) -> None:
    """Refuse a username or secret with a control character, without quoting it.

    A value over more than one line is refused before this; an escape, DEL or C1
    character on one line would otherwise reach the gate's own login to Asterisk.
    """
    # Category Cc: C0 (newline included), DEL and C1.
    if any(unicodedata.category(ch) == "Cc" for ch in value):
        raise ConfigError(f"[{section}] {key} contains a line break or other control character")


def _refuse_placeholder(section: str, key: str, secret: str) -> None:
    """Refuse a secret still set to the example's placeholder, without quoting it."""
    if secret.strip().startswith(PLACEHOLDER_SECRET):
        raise ConfigError(f"[{section}] {key} is still the example's placeholder")


def load_config(path: str) -> Config:
    """Read and validate the config file, raising ConfigError on any problem."""
    # Asterisk's own .conf files take "; comment" after a value, so sysops will
    # too; configparser only treats it as a comment when whitespace precedes it.
    text = _read_config_file(path)
    parser = _parse_ini(text, path, inline_comments=True)
    _refuse_multiline_values(parser)
    _refuse_comments_after_secrets(parser, _parse_ini(text, path, inline_comments=False))

    if not parser.has_section("general"):
        raise ConfigError("[general] section is missing")
    general = parser["general"]
    _check_keys("general", general, GENERAL_KEYS)
    for key in ("listen", "upstream_username", "upstream_secret"):
        if not general.get(key, "").strip():
            raise ConfigError(f"[general] {key} is missing")
    for key in ("upstream_username", "upstream_secret"):
        _refuse_control_characters("general", key, general[key].strip())
    _refuse_placeholder("general", "upstream_secret", general["upstream_secret"])

    local_nodes = _node_list("general", "local_nodes", general.get("local_nodes", ""))
    groups = {
        "club": _node_list("general", "club", general.get("club", "")),
        "outside": _node_list("general", "outside", general.get("outside", "")),
    }

    logins: dict[str, Login] = {}
    link_targets: dict[str, Targets] = {}
    enabled: set[str] = set()
    node_stats: NodeStats | None = None
    sound_folder = ""
    speak: Speak | None = None
    for section in parser.sections():
        values = parser[section]
        if section == "general":
            continue
        if section == NODE_STATS_SECTION:
            node_stats = _load_node_stats(values, local_nodes)
            continue
        if section in OWN_SECTIONS:
            if section == SPEAK_SECTION:
                speak = _load_speak(values)
                folder = speak.folder
            else:
                _check_keys(section, values, PLAY_KEYS)
                folder = sound_folder = _folder(section, values.get("folder", ""))
            if _enabled(section, values):
                if not folder:
                    raise ConfigError(f"[{section}] is enabled but folder is missing")
                if not local_nodes:
                    raise ConfigError(f"[{section}] is enabled but [general] local_nodes is missing")
                enabled.add(section)
            continue
        if section in LINK_SECTIONS:
            _check_keys(section, values, {"enabled", "targets", "exclude"})
            targets = _targets(section, values.get("targets", ""), values.get("exclude", ""), groups)
            if _enabled(section, values):
                if targets.empty:
                    raise ConfigError(f"[{section}] is enabled but targets is missing")
                if not local_nodes:
                    raise ConfigError(f"[{section}] is enabled but [general] local_nodes is missing")
                link_targets[section] = targets
                enabled.add(section)
            continue
        if section in SWITCH_SECTIONS:
            _check_keys(section, values, {"enabled"})
            if _enabled(section, values):
                if section not in NODELESS_SECTIONS and not local_nodes:
                    raise ConfigError(f"[{section}] is enabled but [general] local_nodes is missing")
                enabled.add(section)
            continue
        kind, _, name = section.partition(":")
        if kind != "login" or not LOGIN_NAME.fullmatch(name):
            raise ConfigError(f"[{section}] is not a known section")
        logins[name] = _load_login(section, name, values)
    if not logins:
        raise ConfigError("no [login:NAME] section; nothing could log in")

    return Config(
        local_nodes=local_nodes,
        enabled=frozenset(enabled),
        link_targets=link_targets,
        node_stats=node_stats,
        sound_folder=sound_folder,
        speak=speak,
        listen=general["listen"].strip(),
        port=_port("general", "port", general.get("port", "5038")),
        upstream_host=general.get("upstream_host", "127.0.0.1").strip(),
        upstream_port=_port("general", "upstream_port", general.get("upstream_port", "5038")),
        upstream_username=general["upstream_username"].strip(),
        upstream_secret=general["upstream_secret"].strip(),
        logins=logins,
    )


def _check_keys(section: str, values: configparser.SectionProxy, allowed: set[str]) -> None:
    """Refuse a key the section doesn't take, naming it only if it looks like a setting name."""
    unknown = set(values) - allowed
    if any(not _quotable(values.parser, key) for key in unknown):
        raise ConfigError(f"[{section}] {NOT_NAME_VALUE}")
    if unknown:
        raise ConfigError(f"[{section}] unknown setting: {', '.join(sorted(unknown))}")


def _enabled(section: str, values: configparser.SectionProxy) -> bool:
    """An action section's `enabled`: off unless the sysop says yes."""
    value = values.get("enabled", "no").strip().lower()
    if value not in configparser.ConfigParser.BOOLEAN_STATES:
        raise ConfigError(f"[{section}] enabled must be yes or no")
    return configparser.ConfigParser.BOOLEAN_STATES[value]


def _items(value: str) -> list[str]:
    """A setting's list items, separated by commas or whitespace."""
    return [item for item in re.split(r"[\s,]+", value.strip()) if item]


def _not_a_node_number(section: str, key: str, item: str) -> ConfigError:
    return ConfigError(
        f"[{section}] {key}: {item!r} is not a node number as ASL writes it (no leading zero, at most seven digits)"
    )


def _node_list(section: str, key: str, value: str) -> frozenset[str]:
    """Node numbers separated by commas or spaces, kept as the digit strings sent on the wire."""
    nodes: set[str] = set()
    for item in _items(value):
        if not NODE_NUMBER.fullmatch(item):
            raise _not_a_node_number(section, key, item)
        nodes.add(item)
    return frozenset(nodes)


def _targets(section: str, value: str, exclude: str, groups: dict[str, frozenset[str]]) -> Targets:
    """Expand a section's `targets` and `exclude`.

    `targets` takes `any`, `club`, `outside` and node numbers, in any mix;
    `exclude` the same but `any`. `groups` maps each group name to its
    [general] node list.
    """
    nodes: set[str] = set()
    any_node = False
    for item in _items(value):
        if item.lower() == "any":
            any_node = True
        else:
            nodes |= _target_item(section, "targets", item, groups, "'any', 'club', 'outside' or a node number")
    excluded: set[str] = set()
    for item in _items(exclude):
        if item.lower() == "any":
            raise ConfigError(f"[{section}] exclude can't be 'any'; list what to exclude")
        excluded |= _target_item(section, "exclude", item, groups, "'club', 'outside' or a node number")
    return Targets(nodes=frozenset(nodes), any_node=any_node, exclude=frozenset(excluded))


def _target_item(section: str, key: str, item: str, groups: dict[str, frozenset[str]], choices: str) -> frozenset[str]:
    """One item of a target list: a group's nodes, or one node number."""
    group = item.lower()
    if group in groups:
        if not groups[group]:
            raise ConfigError(f"[{section}] {key} names {group}, but [general] {group} is missing")
        return groups[group]
    if NODE_NUMBER.fullmatch(item):
        return frozenset({item})
    if item.isascii() and item.isdigit():
        raise _not_a_node_number(section, key, item)
    raise ConfigError(f"[{section}] {key}: {item!r} is not {choices}")


def _load_node_stats(values: configparser.SectionProxy, local_nodes: frozenset[str]) -> NodeStats | None:
    """[node_stats], checked even when off so a mistake shows before it is turned on."""
    section = NODE_STATS_SECTION
    _check_keys(section, values, NODE_STATS_KEYS)
    try:
        interval = float(values.get("interval", str(NODE_STATS_DEFAULT_INTERVAL)))
    except ValueError:
        interval = math.nan
    if not math.isfinite(interval) or interval < NODE_STATS_MIN_INTERVAL:
        raise ConfigError(f"[{section}] interval must be a number of seconds, at least {NODE_STATS_MIN_INTERVAL:g}")
    # Fahrenheit by default, as supermon-ng's updater, so swapping it for this changes no card.
    unit = values.get("temp_unit", "F").strip().upper()
    if unit not in ("C", "F"):
        raise ConfigError(f"[{section}] temp_unit must be C or F")
    if not _enabled(section, values):
        return None
    if not local_nodes:
        raise ConfigError(f"[{section}] is enabled but [general] local_nodes is missing")
    return NodeStats(interval=interval, temp_unit=cast(Literal["C", "F"], unit))


def _load_speak(values: configparser.SectionProxy) -> Speak:
    """[speak]'s settings. A program or voice that isn't there is no error here: see Speak.problem."""
    section = SPEAK_SECTION
    _check_keys(section, values, SPEAK_KEYS)
    command = tuple(values.get("command", SPEAK_PROGRAM).split())
    if not command or not command[0].startswith("/"):
        raise ConfigError(f"[{section}] command must start with the full path of a program")
    sox = values.get("sox", SPEAK_SOX).strip()
    if not sox.startswith("/"):
        raise ConfigError(f"[{section}] sox must be the full path of a program")
    try:
        max_chars = int(values.get("max_chars", str(SPEAK_DEFAULT_CHARS)))
    except ValueError:
        max_chars = 0
    if not 1 <= max_chars <= SPEAK_MOST_CHARS:
        raise ConfigError(f"[{section}] max_chars must be a whole number from 1 to {SPEAK_MOST_CHARS}")
    folder = _folder(section, values.get("folder", SPEAK_FOLDER))
    return Speak(folder=folder, command=command, sox=sox, max_chars=max_chars)


def _folder(section: str, value: str) -> str:
    """A folder Asterisk plays from, or "" when unset. It need not exist: that is checked when it is used."""
    folder = value.strip().rstrip("/")
    if value.strip() and (len(folder) > MAX_FOLDER or not SOUND_FOLDER.fullmatch(folder)):
        raise ConfigError(
            f"[{section}] folder must be a full path of letters, digits, _ . - and /,"
            f" with no part starting with a dot, at most {MAX_FOLDER} characters"
        )
    return folder


def _load_login(section: str, name: str, values: configparser.SectionProxy) -> Login:
    _check_keys(section, values, LOGIN_KEYS)
    secret = values.get("secret", "").strip()
    if not secret:
        raise ConfigError(f"[{section}] secret is missing")
    _refuse_control_characters(section, "secret", secret)
    _refuse_placeholder(section, "secret", secret)
    networks = []
    for item in _items(values.get("permit", "")):
        # ipaddress takes a zone since 3.9, but a permit can't be held to one
        # interface: the gate compares addresses only.
        if "%" in item:
            raise ConfigError(
                f"[{section}] permit: {item!r} has an IPv6 zone (%interface), which the gate would ignore;"
                " list the address without it"
            )
        try:
            networks.append(ipaddress.ip_network(item, strict=True))
        except ValueError:
            raise ConfigError(f"[{section}] permit: {item!r} is not an address or network") from None
    if not networks:
        raise ConfigError(f"[{section}] permit is missing; list the addresses this login may come from")
    mode = values.get("mode", "read").strip().lower()
    if mode not in ("read", "write"):
        raise ConfigError(f"[{section}] mode must be read or write")
    return Login(name=name, secret=secret, permit=tuple(networks), mode=cast(Mode, mode))


@dataclass(frozen=True)
class Verdict:
    """The gate's decision on one Command: `text` is what to send, or None to refuse.

    `logged` is False for polls, which would otherwise flood the log. `own` is
    True for the gate's own commands, whose `text` the gate acts on instead.
    """

    text: str | None
    reason: str
    logged: bool = True
    own: bool = False


def _node_command(text: str) -> tuple[str, str, str | None] | None:
    """Match normalised text against the command shapes the gate knows.

    Returns (section, local node, target or None), or None for anything else.
    """
    if match := LINK_COMMAND.fullmatch(text):
        local, code, target = match.groups()
        section = LINK_CODES.get(code)
        return None if section is None else (section, local, target)
    if match := DISCONNECT_ALL_COMMAND.fullmatch(text):
        return DISCONNECT_ALL_SECTION, match[1], None
    if match := DTMF_COMMAND.fullmatch(text):
        return DTMF_SECTION, match[1], None
    if match := RENDER_COMMAND.fullmatch(text) or SPEAK_COMMAND.fullmatch(text):
        return SPEAK_SECTION, match[1], None
    if match := SOUNDS_COMMAND.fullmatch(text) or PLAY_COMMAND.fullmatch(text):
        return PLAY_SECTION, match[1], None
    return None


def _poll_command(text: str) -> tuple[str, str | None] | None:
    """Match normalised text against the read-only commands dashboards poll.

    Returns (section, local node or None), or None for anything else.
    """
    if text in UPTIME_COMMANDS:
        return UPTIME_SECTION, None
    if text in STATUS_COMMANDS:
        return STATUS_SECTION, None
    if match := STATUS_NODE_COMMAND.fullmatch(text):
        return STATUS_SECTION, match[1]
    if text in RX_AUDIO_STATS_COMMANDS:
        return RX_AUDIO_STATS_SECTION, None
    return None


def judge_command(config: Config, login: Login, command: str | None) -> Verdict:
    """Decide whether a logged-in client's Command may reach Asterisk.

    The text is whitespace-normalised first, and only that normalised text is
    ever sent, so what was checked is exactly what runs.
    """
    text = " ".join((command or "").split())
    if text == FEATURES_COMMAND:
        return Verdict(text, "features", logged=False, own=True)
    if poll := _poll_command(text):
        # Read-only, so any login may run it. Dashboards poll these (Allmon3's
        # keepalive every minute, SM-Elite's RX meter several times a second),
        # so like RptStatus they are logged neither way.
        section, local = poll
        if section not in config.enabled:
            return Verdict(None, f"{section} is not enabled", logged=False)
        if local is not None and local not in config.local_nodes:
            return Verdict(None, f"{local} is not a local node", logged=False)
        return Verdict(text, section, logged=False)
    parsed = _node_command(text)
    if parsed is None:
        return Verdict(None, "Command not permitted by the gate")
    section, local, target = parsed
    if login.mode != "write":
        return Verdict(None, "login is read-only")
    if section not in config.enabled:
        return Verdict(None, f"{section} is not enabled")
    if local not in config.local_nodes:
        return Verdict(None, f"{local} is not a local node")
    if target is not None and (reason := config.link_targets[section].refusal(section, target)):
        return Verdict(None, reason)
    return Verdict(text, section, own=section in OWN_SECTIONS)


class CannotPlay(Exception):
    """A gate command passed the rules but can't be carried out. The text goes in `Message:`."""


@dataclass(frozen=True)
class Answer:
    """What one of the gate's own commands came to: lines for the dashboard, or a command for Asterisk to answer."""

    lines: list[str] = field(default_factory=list)
    send: str | None = None
    # Fields for the log line, after the command itself.
    note: str = ""


def _names_inside(folder: os.DirEntry[str]) -> list[str]:
    """The names, without extension, of everything in one subfolder of the sound folder."""
    try:
        return [name.partition(".")[0] for name in os.listdir(folder.path)]
    except OSError as exc:
        # Asterisk may be able to read it, so nothing can be said to be safe. Quoted: a folder's name may hold anything.
        raise CannotPlay(
            f"the folder {quote_for_log(folder.name)} in the sound folder can't be read: {exc.strerror}"
        ) from None


def list_sounds(folder: str) -> list[str]:
    """The sounds that may be played from `folder`: the names, without extension, of its regular files.

    Asterisk is given the name alone and picks the file itself. It follows
    links, and it tries <folder>/<language>/<name> first, even for a full path.
    So a name with a link under any extension, or also found in a subfolder, is
    left out.
    """
    sounds: set[str] = set()
    unsafe: set[str] = set()
    try:
        with os.scandir(folder) as entries:
            for entry in entries:
                name, _, extension = entry.name.partition(".")
                if entry.is_dir():
                    unsafe.update(_names_inside(entry))
                if entry.is_symlink():
                    unsafe.add(name)
                elif entry.is_file() and extension in SOUND_EXTENSIONS and SOUND_NAME.fullmatch(name):
                    sounds.add(name)
    except OSError as exc:
        raise CannotPlay(f"the sound folder can't be read: {exc.strerror}") from None
    return sorted(sounds - unsafe)


def own_section_problems(config: Config) -> dict[str, str | None]:
    """Each of [speak] and [play] that is on, with why it can't work right now, or None if it can."""
    problems: dict[str, str | None] = {}
    if SPEAK_SECTION in config.enabled and config.speak is not None:
        problems[SPEAK_SECTION] = config.speak.problem()
    if PLAY_SECTION in config.enabled:
        try:
            list_sounds(config.sound_folder)
            problems[PLAY_SECTION] = None
        except CannotPlay as exc:
            problems[PLAY_SECTION] = str(exc)
    return problems


def features(config: Config, login: Login) -> list[str]:
    """What `gate features` answers `login`: one line for each feature it may use and that can work."""
    if login.mode != "write":
        return []
    nodes = ",".join(sorted(config.local_nodes, key=int))
    lines = []
    for section, problem in own_section_problems(config).items():
        if problem is None:
            limit = f" max_chars={config.speak.max_chars}" if section == SPEAK_SECTION and config.speak else ""
            lines.append(f"{section} nodes={nodes}{limit}")
    return lines


def log_own_sections(config: Config) -> None:
    """Say at start and reload whether [speak] and [play], if on, can work.

    Not a config error: a missing voice must not take the link commands down with it.
    """
    for section, problem in own_section_problems(config).items():
        if problem is None:
            log.info(f"{section}: ready")
        else:
            log.warning(f"{section}: can't work: {problem}")


def check_speech(text: str, max_chars: int) -> str:
    """The text to speak, composed (NFC) so an accent typed apart counts as its letter, or CannotPlay."""
    text = unicodedata.normalize("NFC", text)
    if len(text) > max_chars:
        raise CannotPlay(f"the text is longer than {max_chars} characters")
    for ch in text:
        if not (ch.isalpha() or (ch.isascii() and ch.isdigit()) or ch in SPEAK_PUNCTUATION):
            shown = ch if ch.isprintable() else f"U+{ord(ch):04X}"
            raise CannotPlay(f"the text has a character that can't be spoken: {shown}")
    if not any(ch.isalnum() for ch in text):
        raise CannotPlay("the text has no letter or digit to speak")
    return text


async def _feed(stdin: asyncio.StreamWriter, data: bytes) -> None:
    """Write a program its whole input. One that exits without reading it all is judged by its exit code."""
    try:
        stdin.write(data)
        await stdin.drain()
        stdin.close()
        await stdin.wait_closed()
    except ConnectionError:
        pass


async def _complaint(stderr: asyncio.StreamReader) -> str:
    """The last line a program wrote to stderr, reading it all so the program never blocks on it."""
    tail = b""
    while chunk := await stderr.read(4096):
        tail = (tail + chunk)[-MAX_COMPLAINT:]
    lines = tail.decode("utf-8", "replace").strip().splitlines()
    return lines[-1] if lines else ""


def _offer_to_oom_killer(pid: int) -> None:
    """Make a program the first thing killed when memory runs out, rather than Asterisk or the gate.

    Raising the score takes no privilege, and the unit leaves /proc writable.
    """
    try:
        with open(f"/proc/{pid}/oom_score_adj", "w", encoding="ascii") as handle:
            handle.write("1000")
    except OSError:
        pass  # Already over, or not Linux.


async def run_program(label: str, argv: tuple[str, ...], data: bytes, limit: int) -> bytes:
    """Run one program of the speech path on `data` and return what it wrote to stdout, at most `limit` bytes.

    Nothing it started outlives the call, however the call ends.
    """
    try:
        proc = await asyncio.create_subprocess_exec(
            *argv, stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE,
            # A session, so a process group, of its own: the program may be a script that starts the real one.
            cwd="/", env=PROGRAM_ENV, start_new_session=True,
        )
    except OSError as exc:
        raise CannotPlay(f"the {label} program can't be run: {exc.strerror}") from None
    assert proc.stdin is not None and proc.stdout is not None and proc.stderr is not None
    # Before it gets its input, so before it does any work.
    _offer_to_oom_killer(proc.pid)
    feed = asyncio.create_task(_feed(proc.stdin, data))
    complaint = asyncio.create_task(_complaint(proc.stderr))
    try:
        output = bytearray()
        while chunk := await proc.stdout.read(65536):
            output += chunk
            if len(output) > limit:
                raise CannotPlay(f"the text takes longer than {MAX_SPEECH_SECONDS} seconds to say")
        await feed
        said = await complaint
        code = await proc.wait()
    finally:
        feed.cancel()
        complaint.cancel()
        try:
            # Even when it ended well: a helper it left behind is still in its group.
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            pass  # Nothing left to kill.
        await proc.wait()
    if code != 0:
        log.error(f"speak: the {label} program failed: exit={code} said={quote_for_log(said)}")
        raise CannotPlay(f"the {label} program failed")
    return bytes(output)


@dataclass(eq=False)
class Rendered:
    """A text made into audio, and who may have it played where."""

    ident: str
    node: str
    login: str
    text: str
    # The file's path without its extension, as `rpt localplay` takes it. Its name
    # is random too, and not the id: every user of the machine can list the folder.
    base: str
    seconds: float
    spoken: bool = False
    expiry: asyncio.TimerHandle | None = None


class Speaker:
    """Renders texts to files Asterisk can play, one at a time per node, and removes them after a while.

    It belongs to the gate, not to a session or a config, so its limits hold
    across dashboards and reloads, and a text can be spoken from another session.
    """

    def __init__(self) -> None:
        self.rendering: set[str] = set()
        # By id. A spoken one stays until its file goes, but can't be spoken again.
        self.kept: dict[str, Rendered] = {}

    async def render(self, speak: Speak, node: str, login: str, text: str) -> Rendered:
        """Render `text`, to be spoken on `node` by `login` and no one else."""
        if node in self.rendering:
            raise CannotPlay(f"{node} is already rendering a text; try again when it is done")
        kept = [rendered for rendered in self.kept.values() if rendered.node == node]
        unspoken = sum(not rendered.spoken for rendered in kept)
        if unspoken >= MAX_UNSPOKEN_PER_NODE:
            raise CannotPlay(
                f"{node} already has {unspoken} rendered texts waiting; speak one, or wait until they expire"
            )
        if len(kept) >= MAX_KEPT_PER_NODE:
            raise CannotPlay(f"{node} has had {len(kept)} texts in a short time; wait a few minutes")
        if problem := speak.problem():
            raise CannotPlay(problem)
        self.rendering.add(node)
        try:
            async with asyncio.timeout(RENDER_TIMEOUT):
                wav = await run_program("text-to-speech", speak.command, f"{text}\n".encode(), MAX_WAV)
                # sox calls an empty input an error, which would blame the wrong program.
                audio = wav and await run_program("sox", (speak.sox, *SOX_ARGS), wav, MAX_SPEECH_SECONDS * MULAW_RATE)
        except TimeoutError:
            raise CannotPlay(f"rendering took longer than {RENDER_TIMEOUT:g} seconds") from None
        finally:
            self.rendering.discard(node)
        if not audio:
            raise CannotPlay("the text-to-speech program made no sound")
        base = os.path.join(speak.folder, f"speak-{node}-{secrets.token_hex(8)}")
        rendered = Rendered(secrets.token_hex(8), node, login, text, base, round(len(audio) / MULAW_RATE, 1))
        try:
            self.write(rendered, audio)
        except OSError as exc:
            # A full disk, say: don't leave half a file behind.
            self.remove(rendered)
            raise CannotPlay(f"the gate can't write in {speak.folder}: {exc.strerror}") from None
        return rendered

    def write(self, rendered: Rendered, audio: bytes) -> None:
        """Write the audio where Asterisk can read it, and keep it for SPEAK_KEEP seconds."""
        # O_EXCL never follows or reuses something already there.
        fd = os.open(f"{rendered.base}.ul", os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with open(fd, "wb") as handle:
            handle.write(audio)
            # Asterisk runs as another user, and the unit's UMask would hide the file from it.
            os.fchmod(fd, 0o644)
        self.kept[rendered.ident] = rendered
        self.keep(rendered)

    def keep(self, rendered: Rendered) -> None:
        """Keep a rendered text for SPEAK_KEEP seconds from now."""
        if rendered.expiry is not None:
            rendered.expiry.cancel()
        rendered.expiry = asyncio.get_running_loop().call_later(SPEAK_KEEP, self.remove, rendered)

    def speak(self, node: str, login: str, ident: str) -> Rendered:
        """Take the text with this id to be played, once.

        An id that is someone else's, another node's, spent, expired or made up
        gets one and the same answer.
        """
        rendered = self.kept.get(ident)
        if rendered is None or rendered.spoken or (rendered.node, rendered.login) != (node, login):
            raise CannotPlay("no text with that id is waiting; it may have been spoken already or expired")
        rendered.spoken = True
        self.keep(rendered)
        return rendered

    def remove(self, rendered: Rendered) -> None:
        """Forget a rendered text and remove its file, if they are still there."""
        if rendered.expiry is not None:
            rendered.expiry.cancel()
        self.kept.pop(rendered.ident, None)
        try:
            os.unlink(f"{rendered.base}.ul")
        except OSError:
            pass

    def remove_all(self) -> None:
        """Remove every file still kept, for shutdown."""
        for rendered in list(self.kept.values()):
            self.remove(rendered)

    @staticmethod
    def remove_leftovers(folder: str) -> None:
        """Remove the rendered files of a gate that was killed. The unit's folder is always new; another may not be."""
        try:
            names = os.listdir(folder)
        except OSError:
            return
        for name in names:
            if RENDERED_FILE.fullmatch(name):
                try:
                    os.unlink(os.path.join(folder, name))
                except OSError:
                    pass


class Refused(Exception):
    """A client message the gate will not forward. The text goes in `Message:`.

    `lines` are the message's lines read so far, kept so the reply can echo
    the ActionID and the log can tell a malformed Login from other messages.
    """

    def __init__(self, message: str, lines: list[bytes], close: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.close = close
        self.action_id = peek_header(lines, "actionid")
        self.action = (peek_header(lines, "action") or "").lower()
        self.username = peek_header(lines, "username")


@dataclass
class Message:
    """One parsed client message: header pairs in order, names as sent."""

    headers: list[tuple[str, str]]

    def get(self, name: str) -> str | None:
        """The first value of a header, matching the name case-insensitively."""
        name = name.lower()
        for key, value in self.headers:
            if key.lower() == name:
                return value
        return None

    @property
    def action(self) -> str:
        """The Action header, lower-cased, or "" when there is none."""
        return (self.get("action") or "").lower()

    def encode(self) -> bytes:
        """Re-emit the message for Asterisk from the parsed pairs."""
        return "".join(f"{k}: {v}\r\n" for k, v in self.headers).encode() + b"\r\n"


async def send_reply(
    writer: asyncio.StreamWriter, response: str, action_id: str | None, message: str, action: str = ""
) -> None:
    """Send a gate-made AMI reply, echoing ActionID when the client sent one.

    `action` is the request's Action, lower-cased. An error answering a Command
    repeats the message in an Output: line, as Asterisk 20 answers a CLI
    command that fails: some dashboards (Allmon3) read only that line.

    Draining every time pauses a client that has stopped reading, instead of
    letting replies pile up in memory.
    """
    echo = f"ActionID: {action_id}\r\n" if action_id is not None else ""
    shown = f"Output: {message}\r\n" if response == "Error" and action == "command" else ""
    writer.write(f"Response: {response}\r\n{echo}Message: {message}\r\n{shown}\r\n".encode())
    await writer.drain()


async def send_output(writer: asyncio.StreamWriter, action_id: str | None, lines: list[str]) -> None:
    """Answer one of the gate's own commands as Asterisk answers a CLI command that printed `lines`."""
    echo = f"ActionID: {action_id}\r\n" if action_id is not None else ""
    output = "".join(f"Output: {line}\r\n" for line in lines)
    writer.write(f"Response: Success\r\n{echo}Message: Command output follows\r\n{output}\r\n".encode())
    await writer.drain()


def _clean_line(raw: bytes) -> str | None:
    """Decode one line, or None if it holds bytes the gate won't pass on."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    return text


def peek_header(lines: list[bytes], name: str) -> str | None:
    """Best-effort first value of a header in raw lines, skipping unclean lines.

    Only used to answer and log a refusal; it never decides what is forwarded.
    """
    for raw in lines:
        text = _clean_line(raw)
        if text is not None and text.partition(":")[0].strip().lower() == name:
            return text.partition(":")[2].strip()
    return None


def parse_message(lines: list[bytes]) -> Message:
    """Parse and check one client message's lines (terminators already removed).

    Refuses anything that could make Asterisk read the message differently
    from the gate: control bytes (a stray CR included), lines with no colon,
    and a second Action or Command header.
    """
    if len(lines) > MAX_HEADERS:
        raise Refused("Too many headers", lines)
    headers: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in lines:
        text = _clean_line(raw)
        if text is None:
            raise Refused("Header contains a control character or invalid UTF-8", lines)
        name, colon, value = text.partition(":")
        name = name.strip()
        if not colon or not name:
            raise Refused("Malformed header line", lines)
        folded = name.lower()
        if folded in ("action", "command") and folded in seen:
            raise Refused(f"Duplicate {name} header", lines)
        seen.add(folded)
        headers.append((name, value.strip()))
    return Message(headers)


async def read_message(reader: asyncio.StreamReader) -> list[bytes] | None:
    """Read one client message's lines, or None at end of stream.

    Raises Refused(close=True) when a line or the message is too long, since
    the stream can't be resynchronised after that.
    """
    lines: list[bytes] = []
    total = 0
    while True:
        try:
            raw = await reader.readuntil(b"\n")
        except asyncio.IncompleteReadError:
            return None
        except asyncio.LimitOverrunError:
            raise Refused("Message too large", lines, close=True) from None
        total += len(raw)
        if len(raw) > MAX_LINE:
            raise Refused("Header line too long", lines, close=True)
        if total > MAX_MESSAGE:
            raise Refused("Message too large", lines, close=True)
        line = raw[:-1]
        if line.endswith(b"\r"):
            line = line[:-1]
        if not line:
            if lines:
                return lines
            continue  # Asterisk ignores stray blank lines between messages; so do we
        lines.append(line)


def source_address(writer: asyncio.StreamWriter) -> IpAddress:
    """The client's address, with IPv4-mapped IPv6 turned back into IPv4."""
    host = writer.get_extra_info("peername")[0].split("%", 1)[0]
    address = ipaddress.ip_address(host)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


def keep_alive(writer: asyncio.StreamWriter) -> None:
    """Turn on TCP keepalive, so a peer that vanished without closing is noticed in about two minutes."""
    sock = writer.get_extra_info("socket")
    if sock is None:
        return
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        for name, value in KEEPALIVE_OPTIONS:
            option = getattr(socket, name, None)
            if option is not None:
                sock.setsockopt(socket.IPPROTO_TCP, option, value)
    except OSError:
        # Already reset by the peer: the connection is ending anyway.
        pass


def hung_up(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> bool:
    """True if the other end has closed its side, even with bytes from before that still unread."""
    if writer.is_closing() or reader.at_eof():
        return True
    # at_eof() stays False while anything is unread, such as a Logoff sent just
    # before the close, so ask the kernel. Linux only; elsewhere at_eof() has to do.
    sock = writer.get_extra_info("socket")
    event = getattr(select, "POLLRDHUP", None)
    if sock is None or event is None:
        return False
    poller = select.poll()
    poller.register(sock, event)
    return bool(poller.poll(0))


def reset(writer: asyncio.StreamWriter) -> None:
    """Close a connection with a reset, dropping everything still queued for the other end.

    abort() drops asyncio's own buffer, but the kernel would still send its
    send queue before the FIN; lingering for zero seconds discards that too.
    """
    sock = writer.get_extra_info("socket")
    if sock is not None:
        try:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
        except OSError:
            # Already gone: there's nothing left to drop.
            pass
    writer.transport.abort()


class UpstreamError(Exception):
    """Asterisk could not be reached or refused the gate's own login."""


class Upstream:
    """The gate's own AMI session to Asterisk for one client."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        self.reader = reader
        self.writer = writer

    @classmethod
    async def open(cls, config: Config, events: str | None) -> "Upstream":
        """Connect and log in with the gate's upstream login."""
        try:
            reader, writer = await asyncio.wait_for(
                asyncio.open_connection(config.upstream_host, config.upstream_port, limit=UPSTREAM_LIMIT),
                UPSTREAM_TIMEOUT,
            )
        except (OSError, asyncio.TimeoutError) as exc:
            raise UpstreamError(f"cannot connect to {config.upstream_host}:{config.upstream_port}") from exc
        keep_alive(writer)
        upstream = cls(reader, writer)
        try:
            try:
                banner = await asyncio.wait_for(reader.readline(), UPSTREAM_TIMEOUT)
            except ValueError:
                # readline() reports a line past the stream limit this way.
                raise UpstreamError("Asterisk's banner is too long") from None
            if not banner.startswith(b"Asterisk Call Manager"):
                raise UpstreamError("upstream port is not Asterisk Manager")
            headers = [
                ("Action", "Login"),
                ("Username", config.upstream_username),
                ("Secret", config.upstream_secret),
                ("ActionID", "gate-login"),
            ]
            if events is not None:
                headers.append(("Events", events))
            writer.write(Message(headers).encode())
            answer = await asyncio.wait_for(upstream.read(), UPSTREAM_TIMEOUT)
            if answer is None or not RESPONSE_SUCCESS.search(answer):
                raise UpstreamError("Asterisk refused the gate's upstream login")
        except (OSError, asyncio.TimeoutError, asyncio.LimitOverrunError) as exc:
            upstream.close()
            raise UpstreamError("Asterisk did not complete the login") from exc
        except (UpstreamError, asyncio.CancelledError):
            # Cancelled by a reload or shutdown mid-login: close the half-open session too.
            upstream.close()
            raise
        return upstream

    async def read(self) -> bytes | None:
        """One whole message from Asterisk, as sent, or None when it closes."""
        try:
            return await self.reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            return None

    @property
    def closed(self) -> bool:
        """True once Asterisk has closed the session, though nothing may have read or written since."""
        return hung_up(self.reader, self.writer)

    def close(self) -> None:
        """Drop the session to Asterisk."""
        self.writer.close()


MILLIDEGREES = re.compile(r"-?[0-9]+")
TEMP_SPAN = (
    "<span style='background-color:{colour};'><b>"
    "<span style='color: black; font-weight: bold;'>{text}</span></b></span>"
)
UPTIME_UNITS = (
    (60 * 60 * 24 * 365 * 10, "decade"),
    (60 * 60 * 24 * 365, "year"),
    (60 * 60 * 24 * 7, "week"),
    (60 * 60 * 24, "day"),
    (60 * 60, "hour"),
)
DF_SUFFIXES = "KMGTPEZYRQ"


def uptime_words(seconds: float) -> str:
    """Seconds of uptime as `uptime -p` (procps-ng 4) words them, with the updater's capital U.

    Quirks kept on purpose so readers see what they saw before: a unit is
    taken only when strictly more than one is left, minutes are shown when
    nonzero or under a minute is left, and only minutes say "0 minutes".
    """
    rest = seconds
    parts: list[str] = []
    for size, name in UPTIME_UNITS:
        if rest > size:
            count = int(rest) // size
            rest -= count * size
            parts.append(f"{count} {name}{'s' if count > 1 else ''}")
    minutes = 0
    if rest > 60:
        minutes = int(rest) // 60
        rest -= minutes * 60
    if minutes or rest < 60:
        parts.append(f"{minutes} minute{'' if minutes == 1 else 's'}")
    return "Up " + ", ".join(parts)


def df_size(size: int) -> str:
    """A byte count as `df -h` shows it: powers of 1024 rounded up, one decimal below 10."""
    if size < 1024:
        return str(size)
    exponent = 0
    while size // 1024 ** (exponent + 1) >= 1 and exponent < len(DF_SUFFIXES):
        exponent += 1
    unit = 1024**exponent
    tenths = -(-size * 10 // unit)
    if tenths < 100:
        return f"{tenths // 10}.{tenths % 10}{DF_SUFFIXES[exponent - 1]}"
    whole = -(-size // unit)
    if whole == 1024 and exponent < len(DF_SUFFIXES):
        return f"1.0{DF_SUFFIXES[exponent]}"
    return f"{whole}{DF_SUFFIXES[exponent - 1]}"


def _read_text(path: str) -> str | None:
    try:
        with open(path, encoding="utf-8") as handle:
            return handle.read().strip()
    except (OSError, UnicodeDecodeError):
        return None


def _celsius(raw: str | None) -> float | None:
    """A sysfs millidegree reading in Celsius, or None if unreadable or not above zero."""
    if raw is None or not MILLIDEGREES.fullmatch(raw):
        return None
    celsius = int(raw) / 1000
    return celsius if celsius > 0 else None


def read_cpu_temp_c() -> float | None:
    """The CPU or SoC temperature in Celsius, or None when no sensor can be read.

    The preference order of supermon-ng's updater: a sensor labelled as the
    CPU or package first, then temp1 of a known CPU driver, then the first
    unlabelled temp1, then the first readable thermal zone. GPU and drive
    sensors are never read.
    """
    unlabelled: list[float] = []
    for device in sorted(glob.glob(os.path.join(HWMON_DIR, "hwmon*"))):
        name = (_read_text(os.path.join(device, "name")) or "").lower()
        if name in SKIP_HWMON_NAMES:
            continue
        for path in sorted(glob.glob(os.path.join(device, "temp*_input"))):
            value = _celsius(_read_text(path))
            if value is None:
                continue
            label = (_read_text(path.replace("_input", "_label")) or "").lower()
            base = os.path.basename(path)
            if label and any(hint in label for hint in CPU_LABEL_HINTS):
                return value
            if name in CPU_HWMON_NAMES and base == "temp1_input":
                return value
            if not label and base == "temp1_input":
                unlabelled.append(value)
    if unlabelled:
        return unlabelled[0]
    for path in sorted(glob.glob(os.path.join(THERMAL_DIR, "thermal_zone*", "temp"))):
        value = _celsius(_read_text(path))
        if value is not None:
            return value
    return None


def _uptime() -> str | None:
    fields = (_read_text(PROC_UPTIME) or "").split()
    try:
        seconds = float(fields[0])
    except (IndexError, ValueError):
        return None
    return uptime_words(seconds) if math.isfinite(seconds) and seconds >= 0 else None


def _load() -> str | None:
    try:
        load = os.getloadavg()
    except OSError:
        return None
    return "Load Average: " + ", ".join(f"{value:.2f}" for value in load)


def _temp(unit: Literal["C", "F"]) -> str | None:
    celsius = read_cpu_temp_c()
    if celsius is None:
        return None
    # Converted before truncating, as the updater does, so the bands match its.
    value = int(celsius * 9 / 5 + 32) if unit == "F" else int(celsius)
    colour = next((colour for top, colour in TEMP_BANDS[unit] if value <= top), TEMP_HOT)
    return TEMP_SPAN.format(colour=colour, text=f"{value} {unit}")


def _disk() -> str | None:
    try:
        st = os.statvfs("/")
    except OSError:
        return None
    block = st.f_frsize or st.f_bsize
    used = (st.f_blocks - st.f_bfree) * block
    available = st.f_bavail * block
    if used < 0 or used + available <= 0:
        return None
    # df rounds the percentage up, over the space users can reach.
    percent = -(-used * 100 // (used + available))
    return f"Disk - {df_size(used)} {percent}% used, {df_size(available)} remains"


def node_stats_variables(unit: Literal["C", "F"]) -> list[str]:
    """The `name=value` pairs for every figure that could be read, in the updater's order.

    A figure that can't be read is left out rather than sent as zero or N/A,
    so a dashboard keeps showing nothing instead of a wrong value.
    """
    figures = {"cpu_up": _uptime(), "cpu_load": _load(), "cpu_temp": _temp(unit), "DISK": _disk()}
    pairs = [f'{name}="{value}"' for name, value in figures.items() if value is not None]
    cores = os.cpu_count()
    if cores:
        # Not in the updater: the logical CPU count, so a reader can judge load per CPU. Others ignore it.
        pairs.append(f"cpu_cores={cores}")
    return pairs


class StatsPublisher:
    """Sets the node stats on every local node each interval, over the gate's own session to Asterisk.

    The session is separate from every client's, so turning stats on or off
    never touches a dashboard. It logs when it starts and when publishing
    fails or recovers, never each round.
    """

    def __init__(self, config: Config, stats: NodeStats) -> None:
        self.config = config
        self.stats = stats
        self.nodes = sorted(config.local_nodes, key=int)
        self.problem: str | None = None

    async def run(self) -> None:
        """Publish until cancelled; on a failure, reconnect after a growing pause."""
        log.info(f"node stats: publishing every {self.stats.interval:g} seconds to {', '.join(self.nodes)}")
        upstream: Upstream | None = None
        retry = NODE_STATS_FIRST_RETRY
        try:
            while True:
                try:
                    if upstream is None:
                        upstream = await Upstream.open(self.config, "off")
                    problem = await self.publish(upstream)
                    self.report(problem)
                    if problem is None:
                        retry = NODE_STATS_FIRST_RETRY
                        await self.idle(upstream, self.stats.interval)
                    else:
                        # A restarted Asterisk may answer before app_rpt is ready, so
                        # a refused round is retried soon, as a dropped session is.
                        await self.idle(upstream, min(retry, self.stats.interval))
                        retry *= 2
                except UpstreamError as exc:
                    if upstream is not None:
                        upstream.close()
                        upstream = None
                    self.report(f"{exc}; retrying")
                    await asyncio.sleep(min(retry, self.stats.interval))
                    retry *= 2
        finally:
            if upstream is not None:
                upstream.close()

    async def idle(self, upstream: Upstream, seconds: float) -> None:
        """Wait `seconds`, but raise UpstreamError as soon as Asterisk drops the session.

        rpt variables vanish when Asterisk restarts, so the figures go back as
        soon as it is up again rather than at the next round.
        """
        loop = asyncio.get_running_loop()
        end = loop.time() + seconds
        while (left := end - loop.time()) > 0:
            try:
                raw = await asyncio.wait_for(upstream.read(), left)
            except asyncio.TimeoutError:
                # Caught first: since 3.11 TimeoutError is an OSError, and it means the wait is over.
                return
            except (OSError, asyncio.LimitOverrunError) as exc:
                raise UpstreamError("lost the session to Asterisk") from exc
            if raw is None:
                raise UpstreamError("Asterisk closed the session")

    def report(self, problem: str | None) -> None:
        """Log a new problem once, and the recovery when it clears."""
        if problem == self.problem:
            return
        if problem is not None:
            log.warning(f"node stats: cannot publish: {problem}")
        else:
            log.info("node stats: publishing again")
        self.problem = problem

    async def publish(self, upstream: Upstream) -> str | None:
        """One round: read the figures and set them on each local node.

        Returns what went wrong without breaking the session (no figures, or
        Asterisk refusing a command), or None. Raises UpstreamError when the
        session itself fails.
        """
        pairs = await asyncio.to_thread(node_stats_variables, self.stats.temp_unit)
        if not pairs:
            return "none of the figures could be read"
        problem = None
        for node in self.nodes:
            action_id = f"node-stats-{node}"
            command = f"rpt set variable {node} {' '.join(pairs)}"
            message = Message([("Action", "Command"), ("Command", command), ("ActionID", action_id)])
            try:
                upstream.writer.write(message.encode())
                await upstream.writer.drain()
                reply = await asyncio.wait_for(self.reply(upstream, action_id), UPSTREAM_TIMEOUT)
            except (OSError, asyncio.TimeoutError, asyncio.LimitOverrunError) as exc:
                raise UpstreamError("Asterisk did not answer") from exc
            if not RESPONSE_SUCCESS.search(reply):
                said = re.search(rb"(?im)^output:\s*(.*?)\s*$", reply) or re.search(
                    rb"(?im)^message:\s*(.*?)\s*$", reply
                )
                reason = said[1].decode("utf-8", "replace") if said else "an error"
                problem = f"Asterisk refused rpt set variable {node}: {quote_for_log(reason)}"
        return problem

    @staticmethod
    async def reply(upstream: Upstream, action_id: str) -> bytes:
        """Asterisk's answer to one of our commands, skipping anything else it sends."""
        wanted = re.compile(rb"(?im)^actionid:\s*" + re.escape(action_id.encode()) + rb"\s*$")
        while True:
            raw = await upstream.read()
            if raw is None:
                raise UpstreamError("Asterisk closed the session")
            if wanted.search(raw):
                return raw


@dataclass
class Session:
    """One dashboard connection, from greeting to close, as shutdown and a reload need to see it."""

    reader: asyncio.StreamReader
    writer: asyncio.StreamWriter
    task: asyncio.Task | None
    source: IpAddress
    # Set only once the login is accepted; until then a reload has nothing to recheck.
    login: Login | None = None
    upstream: Upstream | None = None
    relay: asyncio.Task | None = None
    # Set by a reload that ends the session; whatever the dashboard had already sent is then dropped.
    revoked: bool = False

    def over(self) -> str | None:
        """Why the session is over though its task hasn't noticed yet, being busy; None if it isn't."""
        # First: the relay closes the dashboard's connection as soon as Asterisk closes its own.
        if self.upstream is None or self.upstream.closed:
            return "Asterisk closed the session"
        if hung_up(self.reader, self.writer):
            return "the dashboard closed the connection"
        return None

    def abort(self) -> None:
        """End the session now: reset the dashboard's connection, and stop its relay, upstream session and task.

        A graceful close would wait for the dashboard to read what is queued,
        which a dashboard that has stopped reading never does.
        """
        if self.relay is not None:
            self.relay.cancel()
        if self.upstream is not None:
            self.upstream.close()
        reset(self.writer)
        # Its own cleanup then runs at once, and nothing it had read but not yet handled is acted on.
        if self.task is not None:
            self.task.cancel()


class RefusalLog:
    """Connections refused before the greeting, counted per REFUSAL_PERIOD.

    The first refusal from each source in a period is logged at once. When a
    period in which anything was refused ends, one line sums it up: the counts
    per reason and the sources refused most. A period starts at its first
    refusal, so a quiet gate keeps no timer.
    """

    def __init__(self) -> None:
        self.reasons: dict[str, int] = {}
        # None stands for a failed accept, whose source is unknown.
        self.sources: dict[IpAddress | None, int] = {}
        self.overflow = False
        self.timer: asyncio.TimerHandle | None = None

    def add(self, source: IpAddress | None, reason: str) -> None:
        """Count one refusal, logging it if it is its source's first this period."""
        self.reasons[reason] = self.reasons.get(reason, 0) + 1
        if source in self.sources:
            self.sources[source] += 1
        elif len(self.sources) < MAX_REFUSAL_SOURCES:
            self.sources[source] = 1
            shown = "-" if source is None else source
            log.warning(f"connection refused: source={shown} reason={quote_for_log(reason)}")
        else:
            self.overflow = True
        if self.timer is None:
            self.timer = asyncio.get_running_loop().call_later(REFUSAL_PERIOD, self.summarise)

    def summarise(self) -> None:
        """Log the period's summary, if anything was refused, and start afresh."""
        if self.timer is not None:
            self.timer.cancel()
            self.timer = None
        if not self.reasons:
            return
        reasons = ", ".join(f"{reason}: {count}" for reason, count in self.reasons.items())
        # Most refused first; sorted() keeps first-seen order among equals.
        named = sorted(((s, n) for s, n in self.sources.items() if s is not None), key=lambda item: -item[1])
        sources = ", ".join(f"{source}: {count}" for source, count in named[:SUMMARY_SOURCES])
        more = len(named) - SUMMARY_SOURCES
        if self.overflow:
            sources += f" and over {more} more"
        elif more > 0:
            sources += f" and {more} more"
        shown = f" sources={quote_for_log(sources)}" if sources else ""
        log.warning(
            f"connections refused in the last {REFUSAL_PERIOD:g} s: count={sum(self.reasons.values())}"
            f" reasons={quote_for_log(reasons)}{shown}"
        )
        self.reasons = {}
        self.sources = {}
        self.overflow = False


class Gate:
    """Accepts dashboard connections and runs one session per dashboard."""

    def __init__(self, config: Config) -> None:
        # Swapped whole on reload. Every decision reads it when it is made, so
        # open sessions follow a new config from their next action.
        self.config = config
        # A reload can't rebind the server, so it keeps these from the start.
        self.listening_on = (config.listen, config.port)
        self.sessions: dict[asyncio.StreamWriter, Session] = {}
        self.stats_task: asyncio.Task | None = None
        # Set at shutdown: a connection accepted just before shutdown is reset as soon as its task runs.
        self.stopping = False
        self.refusals = RefusalLog()
        self.speaker = Speaker()

    @staticmethod
    def stats_settings(config: Config) -> tuple[object, ...] | None:
        """Everything the stats publisher uses; a reload that changes none of it leaves it running."""
        if config.node_stats is None:
            return None
        return (
            config.node_stats, config.local_nodes, config.upstream_host, config.upstream_port,
            config.upstream_username, config.upstream_secret,
        )

    def update_stats(self, old: Config | None) -> None:
        """Start, restart or stop the stats publisher to match the current config.

        `old` is the config before a reload, or None at start. A restart
        publishes at once, so a new unit or interval shows without waiting.
        """
        # A publisher that died of an unexpected error is started again even
        # when nothing changed, so a reload is the way to revive it.
        alive = self.stats_task is not None and not self.stats_task.done()
        if old is not None and alive and self.stats_settings(old) == self.stats_settings(self.config):
            return
        if self.stats_task is not None:
            self.stats_task.cancel()
            self.stats_task = None
        if self.config.node_stats is None:
            if old is not None and old.node_stats is not None:
                log.info("node stats: off")
            return
        self.stats_task = asyncio.create_task(StatsPublisher(self.config, self.config.node_stats).run())
        self.stats_task.add_done_callback(self.stats_ended)

    @staticmethod
    def stats_ended(task: asyncio.Task) -> None:
        """Log a publisher that died of an unexpected error, which would otherwise go unseen."""
        if not task.cancelled() and (exc := task.exception()) is not None:
            log.error(f"node stats: stopped by an unexpected error: {type(exc).__name__}: {exc}")

    def reload(self, path: str) -> None:
        """Reread the config file; on any error keep the current config and log why.

        The tests wait for "reloaded" or "reload failed" in these log lines.
        """
        try:
            config = load_config(path)
        except ConfigError as exc:
            log.error(f"reload failed, keeping the old config: config error: {exc}")
            return
        if (config.listen, config.port) != self.listening_on:
            listen, port = self.listening_on
            log.warning(f"reload: listen and port changes need a restart; still listening as {listen} port {port}")
        old, self.config = self.config, config
        # Revoked sessions are closed now, not at their next action: a dashboard
        # that only listens for events may never send one. Before node stats, so
        # a failure there can't leave one open.
        for session in list(self.sessions.values()):
            # Not logged in yet: one reloaded mid-login is rechecked after Upstream.open.
            # Revoked: it stays here until its task ends, and must not be closed twice.
            if session.revoked or session.login is None:
                continue
            current, ended = self.recheck(session.login, session.source)
            if ended:
                session.revoked = True
                session.abort()
                log.warning(
                    f"closed: login={quote_for_log(session.login.name)} source={session.source}"
                    f" reason={quote_for_log(ended)}"
                )
            else:
                session.login = current
        try:
            self.update_stats(old)
        except Exception as exc:
            # Optional, so the new rules stand; a later reload tries again.
            log.error(f"node stats: cannot start: {type(exc).__name__}: {exc}")
        log_own_sections(config)
        log.info(f"reloaded: {path}")

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Run one session until the dashboard or the gate closes it."""
        if self.stopping:
            # Accepted before the server closed, but its task ran only after the
            # sessions were aborted: since 3.12 shutdown would wait for it.
            reset(writer)
            return
        try:
            source = source_address(writer)
        except (TypeError, OSError):
            # Reset before this task ran, so there is no peer address (None) to read;
            # nothing was sent, so there is nothing to log.
            writer.close()
            return
        # Checked before the greeting, with no await before the session is
        # recorded, so a burst of connections can't slip past the limit together.
        if refusal := self.connection_refusal(source):
            writer.close()
            self.refusals.add(source, refusal)
            return
        session = Session(reader, writer, asyncio.current_task(), source)
        self.sessions[writer] = session
        upstream: Upstream | None = None
        try:
            keep_alive(writer)
            writer.write(GREETING)
            login: Login | None = None
            loop = asyncio.get_running_loop()
            deadline = loop.time() + LOGIN_DEADLINE
            before_login = 0
            while True:
                if upstream is None:
                    before_login += 1
                    if before_login > MAX_MESSAGES_BEFORE_LOGIN:
                        log.warning(f"closed: source={source} reason=too many messages before login")
                        return
                try:
                    if upstream is None:
                        try:
                            lines = await asyncio.wait_for(read_message(reader), max(0.0, deadline - loop.time()))
                        except TimeoutError:
                            log.warning(f"closed: source={source} reason=no login in time")
                            return
                    else:
                        lines = await read_message(reader)
                    if lines is None:
                        return
                    message = parse_message(lines)
                except Refused as refusal:
                    if upstream is None and refusal.action == "login":
                        # A malformed Login is a failed login: log it as one and close.
                        log.warning(
                            f"login refused: login={quote_for_log(refusal.username or '')} source={source}"
                            f" reason={quote_for_log('malformed: ' + refusal.message)}"
                        )
                        await send_reply(writer, "Error", refusal.action_id, refusal.message)
                        return
                    self.log_refused(None, login, source, refusal.message)
                    await send_reply(writer, "Error", refusal.action_id, refusal.message, refusal.action)
                    if refusal.close:
                        return
                    continue

                action_id = message.get("actionid")
                action = message.action

                if upstream is None:
                    if action == "login":
                        login = self.authenticate(message, source)
                        if login is None:
                            await send_reply(writer, "Error", action_id, "Authentication failed")
                            return
                        try:
                            upstream = await Upstream.open(self.config, message.get("events"))
                            session.upstream = upstream
                        except UpstreamError as exc:
                            log.error(
                                f"login failed: login={quote_for_log(login.name)} source={source}"
                                f" reason={quote_for_log(str(exc))}"
                            )
                            await send_reply(writer, "Error", action_id, "Asterisk is not available")
                            return
                        # A reload may have revoked the login while Asterisk answered.
                        login, ended = self.recheck(login, source)
                        if ended:
                            log.warning(
                                f"login refused: login={quote_for_log(login.name)} source={source}"
                                f" reason={quote_for_log(ended)}"
                            )
                            await send_reply(writer, "Error", action_id, "Authentication failed")
                            return
                        session.login = login
                        log.info(f"login accepted: login={quote_for_log(login.name)} source={source} mode={login.mode}")
                        await send_reply(writer, "Success", action_id, "Authentication accepted")
                        session.relay = asyncio.create_task(self.relay(upstream, writer))
                    elif action == "logoff":
                        await send_reply(writer, "Goodbye", action_id, "Thanks for all the fish.")
                        return
                    else:
                        if action not in PASS_ANY:
                            self.log_refused(message, None, source, "not logged in")
                        await send_reply(writer, "Error", action_id, "Authentication Required", action)
                    continue

                # A reload keeps this current (a changed mode applies) or ends the
                # session; then anything the client had already sent is dropped.
                if session.revoked or session.login is None:
                    return
                login = session.login
                if action == "login":
                    await send_reply(writer, "Error", action_id, "Already logged in")
                elif action in PASS_ANY:
                    upstream.writer.write(message.encode())
                    # Drain so a client flooding polls is paused, not buffered.
                    await upstream.writer.drain()
                elif action == "command":
                    verdict = judge_command(self.config, login, message.get("command"))
                    if verdict.text is None:
                        if verdict.logged:
                            self.log_refused(message, login, source, verdict.reason)
                        await send_reply(writer, "Error", action_id, verdict.reason, action)
                        continue
                    send, note = verdict.text, ""
                    if verdict.own:
                        try:
                            answer = await self.own_command(session, verdict.text)
                        except asyncio.CancelledError:
                            # Only rendering waits, so only a text can be cut short: by a reload, or shutdown.
                            self.log_refused(
                                message, login, source, "session ended while the text was being rendered"
                            )
                            raise
                        except CannotPlay as exc:
                            self.log_refused(message, login, source, str(exc))
                            await send_reply(writer, "Error", action_id, str(exc), action)
                            continue
                        if answer.send is None:
                            if verdict.logged:
                                self.log_allowed(login, source, verdict, answer.note)
                            await send_output(writer, action_id, answer.lines)
                            continue
                        send, note = answer.send, answer.note
                    # Built fresh: only the checked text and the ActionID go upstream,
                    # never other headers the client added.
                    headers = [("Action", "Command"), ("Command", send)]
                    if action_id is not None:
                        headers.append(("ActionID", action_id))
                    upstream.writer.write(Message(headers).encode())
                    await upstream.writer.drain()
                    if verdict.logged:
                        self.log_allowed(login, source, verdict, note)
                else:
                    reason = self.refusal_reason(message)
                    self.log_refused(message, login, source, reason)
                    await send_reply(writer, "Error", action_id, reason)
        except (ConnectionError, OSError):
            pass
        finally:
            if session.relay:
                session.relay.cancel()
            if session.upstream:
                session.upstream.close()
            writer.close()
            self.sessions.pop(writer, None)

    async def own_command(self, session: Session, text: str) -> Answer:
        """Carry out one of the gate's own commands, already judged."""
        if session.login is None:
            raise CannotPlay("login ended")
        if text == FEATURES_COMMAND:
            return Answer(features(self.config, session.login))
        _, verb, node, *rest = text.split(" ", 3)
        if verb == "render" and self.config.speak is not None:
            speak = self.config.speak
            speech = check_speech(rest[0], speak.max_chars)
            rendered = await self.speaker.render(speak, node, session.login.name, speech)
            # A reload during the render may have turned speak off, or made the login read-only.
            now = judge_command(self.config, session.login, text)
            # And with the session over, no one would learn the id.
            if problem := now.reason if now.text is None else session.over():
                self.speaker.remove(rendered)
                raise CannotPlay(problem)
            return Answer(
                [f"id={rendered.ident} seconds={rendered.seconds} expires={SPEAK_KEEP:g}"],
                note=f" id={quote_for_log(rendered.ident)}",
            )
        if verb in ("speak", "play") and (session.upstream is None or session.upstream.closed):
            # Before the text is spent, so it can still be spoken from a new session.
            raise CannotPlay("Asterisk closed the session")
        if verb == "speak":
            rendered = self.speaker.speak(node, session.login.name, rest[0])
            return Answer(send=f"rpt localplay {node} {rendered.base}", note=f" text={quote_for_log(rendered.text)}")
        sounds = list_sounds(self.config.sound_folder)
        if verb == "sounds":
            return Answer(sounds)
        if rest[0] not in sounds:
            # The log line has the name as it was sent.
            raise CannotPlay("no such sound" if not SOUND_NAME.fullmatch(rest[0]) else f"no sound named {rest[0]}")
        return Answer(send=f"rpt localplay {node} {self.config.sound_folder}/{rest[0]}")

    def connection_refusal(self, source: IpAddress) -> str | None:
        """Why a new connection from `source` is closed before the greeting, or None to greet it.

        A source no login permits is told so by the close (ADR 0001); within
        permitted sources, which login is meant is only judged at Login.
        """
        if not any(login.permits(source) for login in self.config.logins.values()):
            return "source not permitted"
        # Not logged in yet, including one whose Login is still waiting on Asterisk.
        # Counted from the sessions, so a place frees up whenever a session logs in or ends.
        waiting = [session.source for session in self.sessions.values() if session.login is None]
        if waiting.count(source) >= MAX_WAITING_PER_SOURCE:
            return "too many connections from this source waiting to log in"
        if len(waiting) >= MAX_WAITING_FOR_LOGIN:
            return "too many connections waiting to log in"
        return None

    def loop_exception(self, loop: asyncio.AbstractEventLoop, context: dict[str, object]) -> None:
        """Count a failed accept with the refusals; hand every other loop error to asyncio as usual."""
        exc = context.get("exception")
        if (
            context.get("message") == ACCEPT_FAILURE_MESSAGE
            and isinstance(exc, OSError)
            and exc.errno in ACCEPT_FAILURE_ERRNOS
        ):
            name = errno.errorcode.get(exc.errno, str(exc.errno))
            self.refusals.add(None, f"accept failed ({name})")
            return
        loop.default_exception_handler(context)

    def recheck(self, login: Login, source: IpAddress) -> tuple[Login, str | None]:
        """The login as the current config has it, or why its session must end.

        A reload may remove a login, rotate its secret (say, after a leak) or
        drop the session's source from its permit; each ends the session. A
        changed mode simply applies.
        """
        current = self.config.logins.get(login.name)
        if current is None:
            return login, "login removed on reload"
        if current.secret != login.secret:
            return login, "secret changed on reload"
        if not current.permits(source):
            return login, "source not permitted after reload"
        return current, None

    def authenticate(self, message: Message, source: IpAddress) -> Login | None:
        """Check a client Login against the gate's own logins; log the outcome when refused."""
        name = message.get("username") or ""
        secret = (message.get("secret") or "").encode()
        login = self.config.logins.get(name)
        # Compare even for an unknown name so the timing doesn't reveal which names exist.
        expected = login.secret.encode() if login else b"\0" * 32
        secret_ok = hmac.compare_digest(secret, expected)
        if login is None:
            reason = "unknown login"
        elif not login.permits(source):
            reason = "source not permitted"
        elif not secret_ok:
            reason = "wrong secret"
        else:
            return login
        log.warning(f"login refused: login={quote_for_log(name)} source={source} reason={reason}")
        return None

    @staticmethod
    def refusal_reason(message: Message) -> str:
        """The Message: text for an action the gate won't forward."""
        if not message.action:
            return "Missing action in request"
        return f"Action {message.get('action')} not permitted by the gate"

    @staticmethod
    def log_allowed(login: Login, source: IpAddress, verdict: Verdict, note: str = "") -> None:
        """Log one command sent to Asterisk or carried out by the gate, as normalised; `note` is more to say of it."""
        log.info(
            f"allowed: login={quote_for_log(login.name)} source={source}"
            f" command={quote_for_log(verdict.text or '')} reason={quote_for_log(verdict.reason)}{note}"
        )

    @staticmethod
    def log_refused(message: Message | None, login: Login | None, source: IpAddress, reason: str) -> None:
        """Log one refused message; `message` is None when it couldn't be parsed."""
        who = quote_for_log(login.name) if login else "-"
        what = ""
        if message is not None:
            what = f" action={quote_for_log(message.get('action') or '')}"
            # The client's own text, not normalised: a refusal is worth seeing as it was sent.
            command = message.get("command")
            if command is not None:
                what += f" command={quote_for_log(command)}"
        log.warning(f"refused: login={who} source={source}{what} reason={quote_for_log(reason)}")

    @staticmethod
    async def relay(upstream: Upstream, writer: asyncio.StreamWriter) -> None:
        """Copy Asterisk's messages to the client whole; close the client when Asterisk goes."""
        try:
            while True:
                raw = await upstream.read()
                if raw is None:
                    break
                writer.write(raw)
                await writer.drain()
        except (ConnectionError, OSError, asyncio.LimitOverrunError):
            pass
        finally:
            writer.close()

    def abort_all(self) -> None:
        """Abort every session, for shutdown, so none can hold it up."""
        self.stopping = True
        for session in list(self.sessions.values()):
            session.abort()

    async def stop_stats(self) -> None:
        """Stop the stats publisher, if running, and close its session, for shutdown."""
        if self.stats_task is not None:
            self.stats_task.cancel()
            try:
                await self.stats_task
            except (asyncio.CancelledError, Exception):
                # An unexpected error was logged when the task died; shut down cleanly anyway.
                pass
            self.stats_task = None


async def serve(config: Config, path: str) -> None:
    """Listen until SIGTERM or SIGINT; reload the config from `path` on SIGHUP."""
    gate = Gate(config)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    loop.set_exception_handler(gate.loop_exception)
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    # Before "listening on": until it is set, SIGHUP's default action kills the gate.
    loop.add_signal_handler(signal.SIGHUP, gate.reload, path)
    try:
        server = await asyncio.start_server(gate.handle, config.listen, config.port, limit=STREAM_LIMIT)
    except OSError as exc:
        if exc.errno is not None:
            raise
        # asyncio skips each address that fails with EADDRNOTAVAIL and, when
        # none is left, raises an OSError with no errno, dropping the reason.
        # That is the usual boot failure (the tailnet address isn't up yet), so
        # put the reason back for the log line.
        raise OSError(errno.EADDRNOTAVAIL, os.strerror(errno.EADDRNOTAVAIL)) from exc
    for sock in server.sockets:
        host, port = sock.getsockname()[:2]
        shown = f"[{host}]" if ":" in host else host
        log.info(f"listening on {shown}:{port}")
    gate.update_stats(None)
    log_own_sections(config)
    if config.speak is not None and config.speak.folder:
        gate.speaker.remove_leftovers(config.speak.folder)
    await stop.wait()
    # Closed first, so nothing is accepted while the sessions are aborted. Since
    # 3.12 wait_closed() waits for every connection, which the aborts end at once.
    server.close()
    gate.abort_all()
    await gate.stop_stats()
    await server.wait_closed()
    gate.speaker.remove_all()
    # Cancels the summary timer, and logs what this period refused rather than losing it.
    gate.refusals.summarise()
    log.info("stopped")


def main(argv: list[str] | None = None) -> int:
    """Entry point: load the config, then serve. Exit 2 on a bad config."""
    parser = argparse.ArgumentParser(description="AMI proxy for AllStarLink nodes.")
    parser.add_argument("--config", default="/etc/allstar-ami-gate/gate.conf", help="config file path")
    args = parser.parse_args(argv)
    # Until serve() installs the reload handler, an early `systemctl reload`
    # would kill the gate; ignore it instead.
    signal.signal(signal.SIGHUP, signal.SIG_IGN)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        log.error(f"config error: {exc}")
        return 2
    try:
        asyncio.run(serve(config, args.config))
    except OSError as exc:
        log.error(f"cannot listen on {config.listen}:{config.port}: {exc.strerror or exc}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
