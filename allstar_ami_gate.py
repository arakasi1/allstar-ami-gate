#!/usr/bin/env python3
"""allstar-ami-gate: an AMI proxy that lets dashboards poll an AllStarLink node
and, later, send it only the commands its config allows.

Dashboards log in to the gate with a gate-owned login. For each client the gate
opens its own session to Asterisk's AMI with the gate's upstream login, which
never leaves this process. Client messages are parsed, checked and re-emitted;
client bytes are never relayed upstream. Asterisk's replies and events are
relayed back unchanged, one whole message at a time.
"""

from __future__ import annotations

import argparse
import asyncio
import configparser
import hmac
import ipaddress
import json
import logging
import re
import signal
import sys
from dataclasses import dataclass, field

GREETING = b"Asterisk Call Manager/5.0.0\r\n"
# Asterisk's manager reads each line into a 1025-byte buffer and drops longer
# ones, so a line the gate approved must fit well inside that.
MAX_LINE = 1000
MAX_MESSAGE = 8192
MAX_HEADERS = 64
STREAM_LIMIT = 4096
UPSTREAM_LIMIT = 1_000_000
UPSTREAM_TIMEOUT = 8.0
# A client that hasn't logged in gets a short leash, so idle or chatty
# unauthenticated connections can't pile up.
LOGIN_DEADLINE = 30.0
MAX_MESSAGES_BEFORE_LOGIN = 5

# Passed through for any logged-in login. Lower-case action names.
POLLS = frozenset({"ping", "events", "rptstatus", "rptlocalnodes"})
PASS_ANY = POLLS | {"logoff"}

LOGIN_NAME = re.compile(r"[A-Za-z0-9_.@-]+")
GENERAL_KEYS = {"listen", "port", "upstream_host", "upstream_port", "upstream_username", "upstream_secret"}
LOGIN_KEYS = {"secret", "permit", "mode"}

log = logging.getLogger("allstar-ami-gate")


def q(value: str) -> str:
    """Quote a value for a log line so client text can't forge other fields."""
    return json.dumps(value)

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
    mode: str

    def permits(self, source: IpAddress) -> bool:
        """True if `source` is inside one of this login's permitted networks."""
        return any(source.version == net.version and source in net for net in self.permit)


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


def _port(section: str, key: str, value: str) -> int:
    try:
        port = int(value)
    except ValueError:
        raise ConfigError(f"[{section}] {key}: not a port number") from None
    if not 0 <= port <= 65535:
        raise ConfigError(f"[{section}] {key}: not a port number")
    return port


def _safe_parse_error(exc: configparser.Error) -> str:
    """Describe a configparser error without quoting the line, which may hold a secret."""
    if isinstance(exc, configparser.MissingSectionHeaderError):
        return f"line {exc.lineno} comes before any [section]"
    if isinstance(exc, configparser.ParsingError):
        lines = ", ".join(str(lineno) for lineno, _ in exc.errors)
        return f"line {lines}: not 'name = value'"
    if isinstance(exc, configparser.DuplicateOptionError):
        return f"[{exc.section}] {exc.option} is set twice (line {exc.lineno})"
    if isinstance(exc, configparser.DuplicateSectionError):
        return f"[{exc.section}] appears twice (line {exc.lineno})"
    return f"unreadable ({type(exc).__name__})"


def load_config(path: str) -> Config:
    """Read and validate the config file, raising ConfigError on any problem."""
    parser = configparser.ConfigParser(interpolation=None, strict=True, empty_lines_in_values=False)
    try:
        with open(path, encoding="utf-8") as handle:
            parser.read_file(handle, source=path)
    except OSError as exc:
        raise ConfigError(f"cannot read {path}: {exc.strerror}") from None
    except UnicodeDecodeError:
        raise ConfigError(f"{path} is not UTF-8") from None
    except configparser.Error as exc:
        raise ConfigError(_safe_parse_error(exc)) from None

    if not parser.has_section("general"):
        raise ConfigError("[general] section is missing")
    general = parser["general"]
    unknown = set(general) - GENERAL_KEYS
    if unknown:
        raise ConfigError(f"[general] unknown setting: {', '.join(sorted(unknown))}")
    for key in ("listen", "upstream_username", "upstream_secret"):
        if not general.get(key, "").strip():
            raise ConfigError(f"[general] {key} is missing")

    logins: dict[str, Login] = {}
    for section in parser.sections():
        if section == "general":
            continue
        kind, _, name = section.partition(":")
        if kind != "login" or not LOGIN_NAME.fullmatch(name):
            raise ConfigError(f"[{section}] is not a known section")
        logins[name] = _load_login(section, name, parser[section])
    if not logins:
        raise ConfigError("no [login:NAME] section; nothing could log in")

    return Config(
        listen=general["listen"].strip(),
        port=_port("general", "port", general.get("port", "5038")),
        upstream_host=general.get("upstream_host", "127.0.0.1").strip(),
        upstream_port=_port("general", "upstream_port", general.get("upstream_port", "5038")),
        upstream_username=general["upstream_username"].strip(),
        upstream_secret=general["upstream_secret"].strip(),
        logins=logins,
    )


def _load_login(section: str, name: str, values: configparser.SectionProxy) -> Login:
    unknown = set(values) - LOGIN_KEYS
    if unknown:
        raise ConfigError(f"[{section}] unknown setting: {', '.join(sorted(unknown))}")
    secret = values.get("secret", "").strip()
    if not secret:
        raise ConfigError(f"[{section}] secret is missing")
    networks = []
    for item in re.split(r"[\s,]+", values.get("permit", "").strip()):
        if not item:
            continue
        try:
            networks.append(ipaddress.ip_network(item, strict=True))
        except ValueError:
            raise ConfigError(f"[{section}] permit: {item!r} is not an address or network") from None
    if not networks:
        raise ConfigError(f"[{section}] permit is missing; list the addresses this login may come from")
    mode = values.get("mode", "read").strip().lower()
    if mode not in ("read", "write"):
        raise ConfigError(f"[{section}] mode must be read or write")
    return Login(name=name, secret=secret, permit=tuple(networks), mode=mode)


class Refused(Exception):
    """A client message the gate will not forward. The text goes in `Message:`."""

    def __init__(self, message: str, action_id: str | None = None, close: bool = False) -> None:
        super().__init__(message)
        self.message = message
        self.action_id = action_id
        self.close = close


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
        return (self.get("action") or "").lower()

    def encode(self) -> bytes:
        """Re-emit the message for Asterisk from the parsed pairs."""
        return "".join(f"{k}: {v}\r\n" for k, v in self.headers).encode() + b"\r\n"


def reply(response: str, action_id: str | None, message: str) -> bytes:
    """A gate-made AMI reply, with ActionID echoed when the client sent one."""
    echo = f"ActionID: {action_id}\r\n" if action_id is not None else ""
    return f"Response: {response}\r\n{echo}Message: {message}\r\n\r\n".encode()


def _clean_line(raw: bytes) -> str | None:
    """Decode one line, or None if it holds bytes the gate won't pass on."""
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        return None
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in text):
        return None
    return text


def parse_message(lines: list[bytes]) -> Message:
    """Parse and check one client message's lines (terminators already removed).

    Refuses anything that could make Asterisk read the message differently
    from the gate: control bytes (a stray CR included), lines with no colon,
    and a second Action or Command header.
    """
    action_id = None
    for raw in lines:
        text = _clean_line(raw)
        if text is not None and text.partition(":")[0].strip().lower() == "actionid":
            action_id = text.partition(":")[2].strip()
            break

    if len(lines) > MAX_HEADERS:
        raise Refused("Too many headers", action_id)
    headers: list[tuple[str, str]] = []
    seen: set[str] = set()
    for raw in lines:
        text = _clean_line(raw)
        if text is None:
            raise Refused("Header contains a control character or invalid UTF-8", action_id)
        name, colon, value = text.partition(":")
        name = name.strip()
        if not colon or not name:
            raise Refused("Malformed header line", action_id)
        folded = name.lower()
        if folded in ("action", "command") and folded in seen:
            raise Refused(f"Duplicate {name} header", action_id)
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
            raise Refused("Message too large", close=True) from None
        total += len(raw)
        if len(raw) > MAX_LINE:
            raise Refused("Header line too long", close=True)
        if total > MAX_MESSAGE:
            raise Refused("Message too large", close=True)
        line = raw[:-1]
        if line.endswith(b"\r"):
            line = line[:-1]
        if not line:
            if lines:
                return lines
            continue  # blank lines between messages
        lines.append(line)


def source_address(writer: asyncio.StreamWriter) -> IpAddress:
    """The client's address, with IPv4-mapped IPv6 turned back into IPv4."""
    host = writer.get_extra_info("peername")[0].split("%", 1)[0]
    address = ipaddress.ip_address(host)
    if isinstance(address, ipaddress.IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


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
        upstream = cls(reader, writer)
        try:
            banner = await asyncio.wait_for(reader.readline(), UPSTREAM_TIMEOUT)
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
            if answer is None or not re.search(rb"(?im)^response:\s*success\s*$", answer):
                raise UpstreamError("Asterisk refused the gate's upstream login")
        except (OSError, asyncio.TimeoutError, asyncio.LimitOverrunError) as exc:
            upstream.close()
            raise UpstreamError("Asterisk did not complete the login") from exc
        except UpstreamError:
            upstream.close()
            raise
        return upstream

    async def read(self) -> bytes | None:
        """One whole message from Asterisk, as sent, or None when it closes."""
        try:
            return await self.reader.readuntil(b"\r\n\r\n")
        except asyncio.IncompleteReadError:
            return None

    def close(self) -> None:
        self.writer.close()


class Gate:
    """Accepts dashboard connections and runs one session per client."""

    def __init__(self, config: Config) -> None:
        self.config = config
        self.writers: set[asyncio.StreamWriter] = set()

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Run one client session until either side closes."""
        self.writers.add(writer)
        upstream: Upstream | None = None
        relay: asyncio.Task | None = None
        try:
            source = source_address(writer)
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
                    who = q(login.name) if login else "-"
                    log.warning(f"refused: login={who} source={source} reason={q(refusal.message)}")
                    writer.write(reply("Error", refusal.action_id, refusal.message))
                    await writer.drain()
                    if refusal.close:
                        return
                    continue

                action_id = message.get("actionid")
                action = message.action

                if login is None or upstream is None:
                    if action == "login":
                        login = self.authenticate(message, source)
                        if login is None:
                            writer.write(reply("Error", action_id, "Authentication failed"))
                            await writer.drain()
                            return
                        try:
                            upstream = await Upstream.open(self.config, message.get("events"))
                        except UpstreamError as exc:
                            log.error(f"login failed: login={q(login.name)} source={source} reason={q(str(exc))}")
                            writer.write(reply("Error", action_id, "Asterisk is not available"))
                            await writer.drain()
                            return
                        log.info(f"login accepted: login={q(login.name)} source={source} mode={login.mode}")
                        writer.write(reply("Success", action_id, "Authentication accepted"))
                        relay = asyncio.create_task(self.relay(upstream, writer))
                    elif action == "logoff":
                        writer.write(reply("Goodbye", action_id, "Thanks for all the fish."))
                        await writer.drain()
                        return
                    else:
                        if action not in PASS_ANY:
                            self.log_refused(message, "-", source, "not logged in")
                        writer.write(reply("Error", action_id, "Authentication Required"))
                    await writer.drain()
                    continue

                # Drain after every write, both ways, so a client that stops
                # reading (or floods) is paused instead of growing buffers.
                if action == "login":
                    writer.write(reply("Error", action_id, "Already logged in"))
                    await writer.drain()
                elif action in PASS_ANY:
                    upstream.writer.write(message.encode())
                    await upstream.writer.drain()
                else:
                    reason = self.refusal_reason(message)
                    self.log_refused(message, q(login.name), source, reason)
                    writer.write(reply("Error", action_id, reason))
                    await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            if relay:
                relay.cancel()
            if upstream:
                upstream.close()
            writer.close()
            self.writers.discard(writer)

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
        log.warning(f"login refused: login={q(name)} source={source} reason={reason}")
        return None

    @staticmethod
    def refusal_reason(message: Message) -> str:
        """The Message: text for an action the gate won't forward."""
        if not message.action:
            return "Missing action in request"
        if message.action == "command":
            return "Command not permitted by the gate"
        return f"Action {message.get('action')} not permitted by the gate"

    @staticmethod
    def log_refused(message: Message, login: str, source: IpAddress, reason: str) -> None:
        command = message.get("command")
        what = f"action={q(message.get('action') or '')}" + (f" command={q(command)}" if command is not None else "")
        log.warning(f"refused: login={login} source={source} {what} reason={q(reason)}")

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

    def close_all(self) -> None:
        for writer in list(self.writers):
            writer.close()


async def serve(config: Config) -> None:
    """Listen until SIGTERM or SIGINT."""
    gate = Gate(config)
    server = await asyncio.start_server(gate.handle, config.listen, config.port, limit=STREAM_LIMIT)
    for sock in server.sockets:
        host, port = sock.getsockname()[:2]
        shown = f"[{host}]" if ":" in host else host
        log.info(f"listening on {shown}:{port}")
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stop.set)
    await stop.wait()
    server.close()
    gate.close_all()
    await server.wait_closed()
    log.info("stopped")


def main(argv: list[str] | None = None) -> int:
    """Entry point: load the config, then serve. Exit 2 on a bad config."""
    parser = argparse.ArgumentParser(description="AMI proxy for AllStarLink nodes.")
    parser.add_argument("--config", default="/etc/allstar-ami-gate/gate.conf", help="config file path")
    args = parser.parse_args(argv)
    logging.basicConfig(stream=sys.stderr, level=logging.INFO, format="%(levelname)s: %(message)s")
    try:
        config = load_config(args.config)
    except ConfigError as exc:
        log.error(f"config error: {exc}")
        return 2
    try:
        asyncio.run(serve(config))
    except OSError as exc:
        log.error(f"cannot listen on {config.listen}:{config.port}: {exc.strerror}")
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
