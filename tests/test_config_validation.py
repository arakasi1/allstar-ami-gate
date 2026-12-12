"""Config rules: node numbers as ASL writes them, one-line values, unscoped permits, and errors that echo nothing.

Each rule is checked both ways a sysop meets it: a gate started on the bad
config exits 2 with the message, and a reload with it keeps the old rules.
"""

from __future__ import annotations

import asyncio
import errno
import os
import unittest
from collections.abc import Callable
from pathlib import Path

from tests.harness import (
    TIMEOUT,
    UPSTREAM_SECRET,
    UPSTREAM_USER,
    VIEWER_SECRET,
    WRITER_SECRET,
    GateProcess,
    GateTestCase,
    run_gate_to_exit,
)
from tests.test_link_commands import link_config
from tests.test_reload import ReloadTestCase

# Each case: what it is, how it breaks the good config, and the error it must give.
Case = tuple[str, Callable[[str], str], str]
ASL_FORM = "is not a node number as ASL writes it"


def _node_cases() -> list[Case]:
    """A zero-padded and an eight-digit node number in each setting that takes node numbers."""
    cases: list[Case] = []
    for bad in ("01998", "12345678"):
        cases += [
            (f"local_nodes {bad}", lambda t, b=bad: t.replace("local_nodes = 1999", f"local_nodes = {b}", 1),
             f"[general] local_nodes: '{bad}' {ASL_FORM}"),
            (f"club {bad}", lambda t, b=bad: t.replace("club = 1998, 1996", f"club = 1998, {b}", 1),
             f"[general] club: '{bad}' {ASL_FORM}"),
            (f"outside {bad}", lambda t, b=bad: t.replace("outside = 1995", f"outside = {b}", 1),
             f"[general] outside: '{bad}' {ASL_FORM}"),
            (f"targets {bad}", lambda t, b=bad: t.replace("targets = club, 1997", f"targets = club, {b}", 1),
             f"[connect] targets: '{bad}' {ASL_FORM}"),
            (f"exclude {bad}",
             lambda t, b=bad: t.replace("targets = club, 1997\n", f"targets = club, 1997\nexclude = {b}\n", 1),
             f"[connect] exclude: '{bad}' {ASL_FORM}"),
        ]
    return cases


NODE_CASES = _node_cases()

# The tail of each value is what a stray line or control character would carry; it must never be echoed.
HIDDEN = "Hidden-S3cret-tail"
MULTILINE = "runs over more than one line; put it on one line"
CONTROL_CASES: list[Case] = [
    ("upstream_username over two lines",
     lambda t: t.replace(f"upstream_username = {UPSTREAM_USER}\n", f"upstream_username = {UPSTREAM_USER}\n  {HIDDEN}\n"),
     f"[general] upstream_username {MULTILINE}"),
    ("upstream_secret over two lines",
     lambda t: t.replace(f"upstream_secret = {UPSTREAM_SECRET}\n", f"upstream_secret = {UPSTREAM_SECRET}\n  {HIDDEN}\n"),
     f"[general] upstream_secret {MULTILINE}"),
    ("login secret over two lines",
     lambda t: t.replace(f"secret = {WRITER_SECRET}\n", f"secret = {WRITER_SECRET}\n  {HIDDEN}\n"),
     f"[login:writer] secret {MULTILINE}"),
    ("login secret with an escape",
     lambda t: t.replace(f"secret = {VIEWER_SECRET}\n", f"secret = viewer-\x1b{HIDDEN}\n"),
     "[login:viewer] secret contains a line break or other control character"),
    ("upstream_secret with a DEL",
     lambda t: t.replace(f"upstream_secret = {UPSTREAM_SECRET}\n", f"upstream_secret = upstream-\x7f{HIDDEN}\n"),
     "[general] upstream_secret contains a line break or other control character"),
    ("login secret with a C1 control (NEL)",
     lambda t: t.replace(f"secret = {VIEWER_SECRET}\n", f"secret = viewer-\x85{HIDDEN}\n"),
     "[login:viewer] secret contains a line break or other control character"),
]

SCOPED_CASES: list[Case] = [
    (permit, lambda t, p=permit: t.replace("permit = 127.0.0.0/8", f"permit = 127.0.0.0/8, {p}", 1),
     f"[login:writer] permit: '{permit}' has an IPv6 zone")
    for permit in ("fe80::1%eth0", "fe80::%eth0/64")
]

# A secret that ends in "=", written with the "=" before it left out: configparser
# then reads the whole line as a setting name, which is lower-cased.
WOULD_BE_SECRET = "secretAbc+/xyz="
NOT_NAME_VALUE = "has a line that is not 'name = value'; is an '=' missing?"
# Lower-cased, as configparser leaves them; none may appear anywhere in the output.
LEAKS = ("abc+/xyz", "abc123xyz", "secretab")
MALFORMED_CASES: list[Case] = [
    ("login section", lambda t: t.replace(f"secret = {WRITER_SECRET}\n", f"{WOULD_BE_SECRET}\n", 1),
     f"[login:writer] {NOT_NAME_VALUE}"),
    ("login section, with a space", lambda t: t.replace(f"secret = {WRITER_SECRET}\n", "secret Abc+/xyz=\n", 1),
     f"[login:writer] {NOT_NAME_VALUE}"),
    ("general section",
     lambda t: t.replace(f"upstream_secret = {UPSTREAM_SECRET}\n", f"upstream_secret = {UPSTREAM_SECRET}\n{WOULD_BE_SECRET}\n"),
     f"[general] {NOT_NAME_VALUE}"),
    ("action section", lambda t: t.replace("[connect]\nenabled = yes\n", f"[connect]\nenabled = yes\n{WOULD_BE_SECRET}\n", 1),
     f"[connect] {NOT_NAME_VALUE}"),
    ("twice in one section",
     lambda t: t.replace(f"secret = {WRITER_SECRET}\n", f"secret = {WRITER_SECRET}\n{WOULD_BE_SECRET}\n{WOULD_BE_SECRET}\n", 1),
     f"[login:writer] {NOT_NAME_VALUE}"),
    # Only letters and digits: lower-cased by configparser, it would look like a setting name.
    ("mixed case, letters and digits only",
     lambda t: t.replace(f"secret = {WRITER_SECRET}\n", "secretAbc123XyZ=\n", 1),
     f"[login:writer] {NOT_NAME_VALUE}"),
    # configparser also splits at ":", so only the part before it would be named.
    ("with a colon", lambda t: t.replace(f"secret = {WRITER_SECRET}\n", "secretAb:cd=\n", 1),
     f"[login:writer] {NOT_NAME_VALUE}"),
    # Setting-shaped, but longer than any setting name.
    ("33 characters", lambda t: t.replace("mode = write\n", "mode = write\n" + "q" * 33 + " = 1\n", 1),
     f"[login:writer] {NOT_NAME_VALUE}"),
]


def _continued(line: str) -> Callable[[str], str]:
    """Break the config by putting an indented HIDDEN line under `line`, which configparser joins onto it."""
    return lambda t: t.replace(f"{line}\n", f"{line}\n  {HIDDEN}\n", 1)


MULTILINE_CASES: list[Case] = [
    ("listen", _continued("listen = 127.0.0.1"), f"[general] listen {MULTILINE}"),
    ("upstream_host", _continued("upstream_host = 127.0.0.1"), f"[general] upstream_host {MULTILINE}"),
    ("local_nodes", _continued("local_nodes = 1999"), f"[general] local_nodes {MULTILINE}"),
    ("club", _continued("club = 1998, 1996"), f"[general] club {MULTILINE}"),
    ("outside", _continued("outside = 1995"), f"[general] outside {MULTILINE}"),
    ("permit", _continued("permit = 127.0.0.0/8"), f"[login:writer] permit {MULTILINE}"),
    ("targets", _continued("targets = club, 1997"), f"[connect] targets {MULTILINE}"),
    ("exclude",
     lambda t: t.replace("targets = club, 1997\n", f"targets = club, 1997\nexclude = 1995\n  {HIDDEN}\n", 1),
     f"[connect] exclude {MULTILINE}"),
    # The first line empty and the value under it: still more than one line.
    ("permit written on the next line", lambda t: t.replace("permit = 127.0.0.1\n", "permit =\n  127.0.0.1\n", 1),
     f"[login:viewer] permit {MULTILINE}"),
    # A line that can't be named keeps the generic message, continuation or not.
    ("a line missing its '=' with a line under it",
     lambda t: t.replace(f"secret = {WRITER_SECRET}\n", f"{WOULD_BE_SECRET}\n  {HIDDEN}\n", 1),
     f"[login:writer] {NOT_NAME_VALUE}"),
]


class ConfigRulesAtStartTests(unittest.IsolatedAsyncioTestCase):
    """A gate started on a config that breaks a rule exits 2 with the reason, quoting no secret."""

    async def assert_exit_2(self, cases: list[Case]) -> None:
        good = link_config(5038, ("connect",))
        for name, breaking, message in cases:
            with self.subTest(name):
                text = breaking(good)
                self.assertNotEqual(text, good, "the case changed nothing")
                code, out = await run_gate_to_exit(text)
                self.assertEqual(code, 2, out)
                self.assertIn(f"config error: {message}", out)
                for secret in (UPSTREAM_SECRET, VIEWER_SECRET, WRITER_SECRET, HIDDEN):
                    self.assertNotIn(secret, out)
                for leak in LEAKS:
                    self.assertNotIn(leak, out.lower())

    async def test_node_numbers_must_be_written_as_asl_writes_them_in_every_setting(self) -> None:
        await self.assert_exit_2(NODE_CASES)

    async def test_control_characters_and_continuation_lines_are_refused_in_usernames_and_secrets(self) -> None:
        await self.assert_exit_2(CONTROL_CASES)

    async def test_a_value_over_more_than_one_line_is_refused_and_not_echoed(self) -> None:
        await self.assert_exit_2(MULTILINE_CASES)

    async def test_a_scoped_ipv6_permit_is_refused(self) -> None:
        await self.assert_exit_2(SCOPED_CASES)

    async def test_a_line_missing_its_equals_sign_names_the_section_and_echoes_nothing(self) -> None:
        await self.assert_exit_2(MALFORMED_CASES)

    async def test_a_setting_name_of_32_characters_is_still_named(self) -> None:
        text = link_config(5038, ("connect",)).replace("mode = write\n", "mode = write\n" + "q" * 32 + " = 1\n", 1)
        code, out = await run_gate_to_exit(text)
        self.assertEqual(code, 2, out)
        self.assertIn("config error: [login:writer] unknown setting: " + "q" * 32, out)

    async def test_node_numbers_of_one_to_seven_digits_still_load(self) -> None:
        # A guard for configs that were valid before: EchoLink's 3xxxxxx included.
        text = link_config(5038, ("connect",)).replace("local_nodes = 1999", "local_nodes = 1999, 1")
        text = text.replace("targets = club, 1997", "targets = club, 1997, 3000000, 9999999", 1)
        gate = GateProcess(text)
        await gate.start()
        await gate.stop()


class ConfigRulesOnReloadTests(ReloadTestCase):
    """A reload with a config that breaks a rule logs why and keeps the old rules, quoting no secret."""

    async def assert_kept(self, cases: list[Case]) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        good = self.config()
        for name, breaking, message in cases:
            with self.subTest(name):
                text = breaking(good)
                self.assertNotEqual(text, good, "the case changed nothing")
                line = await self.gate.reload(text)
                self.assertIn("reload failed, keeping the old config", line)
                self.assertIn(f"config error: {message}", line)
                # The old rules and logins still stand.
                self.assert_forwarded(await self.send_command(client, upstream), upstream)
        await self.logged_in("viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        for secret in (UPSTREAM_SECRET, VIEWER_SECRET, WRITER_SECRET, HIDDEN):
            self.assertNotIn(secret, out)
        for leak in LEAKS:
            self.assertNotIn(leak, out.lower())

    async def test_node_numbers_must_be_written_as_asl_writes_them_in_every_setting(self) -> None:
        await self.assert_kept(NODE_CASES)

    async def test_control_characters_and_continuation_lines_are_refused_in_usernames_and_secrets(self) -> None:
        await self.assert_kept(CONTROL_CASES)

    async def test_a_value_over_more_than_one_line_is_refused_and_not_echoed(self) -> None:
        await self.assert_kept(MULTILINE_CASES)

    async def test_a_scoped_ipv6_permit_is_refused(self) -> None:
        await self.assert_kept(SCOPED_CASES)

    async def test_a_line_missing_its_equals_sign_names_the_section_and_echoes_nothing(self) -> None:
        await self.assert_kept(MALFORMED_CASES)


async def feed_fifo(path: Path, text: str) -> None:
    """Write `text` into a named pipe once, as soon as the gate opens it for reading."""
    loop = asyncio.get_running_loop()
    end = loop.time() + TIMEOUT
    while True:
        try:
            # Non-blocking, so a gate that never opens the pipe can't hang the test.
            fd = os.open(path, os.O_WRONLY | os.O_NONBLOCK)
            break
        except OSError as exc:
            if exc.errno != errno.ENXIO or loop.time() > end:
                raise
            await asyncio.sleep(0.01)
    try:
        os.set_blocking(fd, True)
        os.write(fd, text.encode())
    finally:
        os.close(fd)


@unittest.skipUnless(hasattr(os, "mkfifo"), "needs named pipes")
class ReadOnceTests(GateTestCase):
    """A named pipe gives its text to one read only: a gate that opened its config twice would wait forever."""

    def make_config(self, upstream_port: int) -> str:
        return link_config(upstream_port, ("connect",))

    async def test_the_config_is_read_once_at_start(self) -> None:
        gate = GateProcess("")
        gate.config_path.unlink()
        os.mkfifo(gate.config_path)
        feeding = asyncio.create_task(feed_fifo(gate.config_path, link_config(self.fake.port, ("connect",))))
        try:
            await gate.start()
            await feeding
        finally:
            feeding.cancel()
            await gate.stop()

    async def test_the_config_is_read_once_on_reload(self) -> None:
        self.gate.config_path.unlink()
        os.mkfifo(self.gate.config_path)
        feeding = asyncio.create_task(feed_fifo(self.gate.config_path, link_config(self.fake.port, ())))
        try:
            line = await self.gate.signal_reload()
            await feeding
        finally:
            feeding.cancel()
        self.assertIn("reloaded", line)


if __name__ == "__main__":
    unittest.main()
