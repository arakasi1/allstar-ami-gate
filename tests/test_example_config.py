"""The shipped example config: it loads as written and leaves every action off."""

from __future__ import annotations

import configparser
import re
import unittest
from pathlib import Path

from tests.harness import UPSTREAM_SECRET, UPSTREAM_USER, GateTestCase, header, outputs, run_gate_to_exit
from tests.test_link_commands import LINK_SECTIONS, SWITCH_SECTIONS

EXAMPLE = Path(__file__).resolve().parent.parent / "gate.conf.example"

# The example's write login. A read login is refused every command before the
# gate looks at the sections, so only a write login shows that each is off.
WRITE_LOGIN = "operator"

# Every setting the gate reads, duplicated on purpose: tests don't import the gate.
GENERAL_KEYS = {
    "listen", "port", "upstream_host", "upstream_port", "upstream_username", "upstream_secret",
    "local_nodes", "club", "outside",
}
LOGIN_KEYS = {"secret", "permit", "mode"}

# A secret for each of the example's logins, standing in for the CHANGE-ME ones.
LOGIN_SECRETS = {"viewer": "viewer-S3cret", WRITE_LOGIN: "operator-S3cret"}

# Every command shape the gate knows, with the section that must be off for it.
COMMANDS = (
    ("rpt cmd 1999 ilink 3 1998", "connect"),
    ("rpt cmd 1999 ilink 13 1998", "connect_permanent"),
    ("rpt cmd 1999 ilink 2 1998", "monitor"),
    ("rpt cmd 1999 ilink 12 1998", "monitor_permanent"),
    ("rpt cmd 1999 ilink 8 1998", "local_monitor"),
    ("rpt cmd 1999 ilink 18 1998", "local_monitor"),
    ("rpt cmd 1999 ilink 1 1998", "disconnect"),
    ("rpt cmd 1999 ilink 11 1998", "disconnect"),
    ("rpt cmd 1999 ilink 6", "disconnect_all"),
    ("rpt fun 1999 *31998", "dtmf"),
    ("core show uptime", "uptime"),
    ("core show uptime seconds", "uptime"),
    ("core show version", "status"),
    ("rpt stats 1999", "status"),
    ("rpt lstats 1999", "status"),
    ("radio tune menu-support Y", "rx_audio_stats"),
    ("susb tune menu-support Y", "rx_audio_stats"),
    ("gate render 1999 hello", "speak"),
    ("gate speak 1999 0123456789abcdef", "speak"),
    ("gate sounds 1999", "play"),
    ("gate play 1999 hello", "play"),
)


def section_of(text: str, section: str) -> tuple[int, int]:
    """The start and end offsets of `[section]`'s body in the config text."""
    start = text.index(f"\n[{section}]\n") + len(f"\n[{section}]\n")
    following = re.search(r"(?m)^\[", text[start:])
    return start, start + following.start() if following else len(text)


def override(text: str, section: str, key: str, value: str) -> str:
    """Replace the one `key = ...` line in a section, failing if it isn't there exactly once.

    The rest of the file stays byte for byte as shipped, comments included.
    """
    start, end = section_of(text, section)
    body, count = re.subn(rf"(?m)^{key} = .*$", f"{key} = {value}", text[start:end])
    assert count == 1, f"[{section}] has {count} {key} lines"
    return text[:start] + body + text[end:]


def with_secrets(text: str) -> str:
    """The example with every CHANGE-ME secret replaced, as a sysop must before starting it."""
    text = override(text, "general", "upstream_secret", UPSTREAM_SECRET)
    for login, secret in LOGIN_SECRETS.items():
        text = override(text, f"login:{login}", "secret", secret)
    return text


class ExampleConfigFileTests(unittest.IsolatedAsyncioTestCase):
    async def test_every_section_and_setting_is_there(self) -> None:
        # An action section left out would read as off too; the guide must show it.
        parser = configparser.ConfigParser(interpolation=None)
        parser.read_string(EXAMPLE.read_text())
        for section in LINK_SECTIONS:
            self.assertEqual(set(parser[section]), {"enabled", "targets", "exclude"}, section)
        for section in SWITCH_SECTIONS:
            self.assertEqual(set(parser[section]), {"enabled"}, section)
        self.assertEqual(set(parser["general"]), GENERAL_KEYS)
        self.assertEqual(set(parser["node_stats"]), {"enabled", "interval", "temp_unit"})
        self.assertEqual(parser["node_stats"]["enabled"], "no")
        self.assertEqual(set(parser["speak"]), {"enabled", "max_chars", "command", "sox", "folder"})
        self.assertEqual(set(parser["play"]), {"enabled", "folder"})
        logins = [s for s in parser.sections() if s.startswith("login:")]
        self.assertIn(f"login:{WRITE_LOGIN}", logins)
        for section in logins:
            self.assertEqual(set(parser[section]), LOGIN_KEYS, section)

    async def test_refused_as_shipped_for_its_placeholder_secrets(self) -> None:
        code, output = await run_gate_to_exit(EXAMPLE.read_text())
        self.assertEqual(code, 2, output)
        self.assertIn("config error: [general] upstream_secret is still the example's placeholder", output)
        self.assertNotIn("CHANGE-ME", output)

    async def test_loads_once_the_secrets_are_set(self) -> None:
        # It names a documentation address no test machine has, so a gate that
        # accepts the config still exits, with 1 (can't listen) rather than 2.
        code, output = await run_gate_to_exit(with_secrets(EXAMPLE.read_text()))
        self.assertEqual(code, 1, output)
        self.assertIn("cannot listen on 192.0.2.10:5038", output)


class ExampleConfigTests(GateTestCase):
    """A gate started on the example file, changed only where a test must reach it."""

    def make_config(self, upstream_port: int) -> str:
        text = with_secrets(EXAMPLE.read_text())
        # A test can't bind the node's address, and the fake AMI takes only the
        # harness's upstream login.
        for key, value in (
            ("listen", "127.0.0.1"),
            ("port", "0"),
            ("upstream_host", "127.0.0.1"),
            ("upstream_port", str(upstream_port)),
            ("upstream_username", UPSTREAM_USER),
        ):
            text = override(text, "general", key, value)
        return override(text, f"login:{WRITE_LOGIN}", "permit", "127.0.0.1")

    def write_secret(self) -> str:
        """The write login's secret, as set by with_secrets."""
        return LOGIN_SECRETS[WRITE_LOGIN]

    async def test_every_action_is_off_even_for_the_write_login(self) -> None:
        client, upstream = await self.logged_in(WRITE_LOGIN, self.write_secret())
        for text, section in COMMANDS:
            with self.subTest(command=text):
                reply = await client.request(("Action", "Command"), ("Command", text), ("ActionID", "c1"))
                self.assertEqual(header(reply, "response"), "Error", reply)
                self.assertEqual(header(reply, "message"), f"{section} is not enabled", reply)
                self.assertEqual(header(reply, "actionid"), "c1", reply)
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])

    async def test_no_feature_is_offered(self) -> None:
        client, _ = await self.logged_in(WRITE_LOGIN, self.write_secret())
        reply = await client.request(("Action", "Command"), ("Command", "gate features"), ("ActionID", "f1"))
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual(outputs(reply), [])

    async def test_node_stats_are_off(self) -> None:
        client, upstream = await self.logged_in(WRITE_LOGIN, self.write_secret())
        await self.sync(client, upstream)
        self.assertEqual(len(self.fake.connections), 1)
        self.assertNotIn("node stats", await self.stop_gate())

    async def test_status_polls_pass(self) -> None:
        client, upstream = await self.logged_in(WRITE_LOGIN, self.write_secret())
        reply = await client.request(("Action", "RptStatus"), ("ActionID", "s1"))
        self.assertEqual(header(reply, "node"), "1999", reply)
        self.assertEqual(upstream.actions(), ["Login", "RptStatus"])
