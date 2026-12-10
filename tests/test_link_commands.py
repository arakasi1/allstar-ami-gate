"""Telling a repeater to dial: link commands for write logins, and uptime."""

from __future__ import annotations

import unittest

from tests.harness import (
    VIEWER_SECRET,
    WRITER_SECRET,
    AmiClient,
    FakeConnection,
    GateProcess,
    GateTestCase,
    build,
    default_config,
    header,
    run_gate_to_exit,
)

LINK_SECTIONS = ("connect", "connect_permanent", "disconnect")


def link_config(upstream_port: int, enabled: tuple[str, ...] = (), targets: str = "club, 1997") -> str:
    """The default config plus local node 1999, a club group and every action section."""
    text = default_config(upstream_port).replace(
        "[login:viewer]", "local_nodes = 1999\nclub = 1998, 1996\n\n[login:viewer]"
    )
    for section in LINK_SECTIONS:
        on = "yes" if section in enabled else "no"
        text += f"\n[{section}]\nenabled = {on}\ntargets = {targets}\n"
    on = "yes" if "uptime" in enabled else "no"
    return text + f"\n[uptime]\nenabled = {on}\n"


class LinkTestCase(GateTestCase):
    """A gate with the sections in ENABLED turned on; helpers for sending commands."""

    ENABLED: tuple[str, ...] = ()

    def make_config(self, upstream_port: int) -> str:
        return link_config(upstream_port, self.ENABLED)

    async def command(
        self, text: str, user: str = "writer", secret: str = WRITER_SECRET
    ) -> tuple[str, AmiClient, FakeConnection]:
        """Log in, send one Command, and return the reply, the client and its upstream."""
        client, upstream = await self.logged_in(user, secret)
        reply = await client.request(("Action", "Command"), ("Command", text), ("ActionID", "c1"))
        return reply, client, upstream

    async def assert_passed(self, text: str, sent: str, user: str = "writer", secret: str = WRITER_SECRET) -> None:
        """`text` reaches Asterisk as exactly `sent`, and Asterisk's reply comes back."""
        reply, _, upstream = await self.command(text, user, secret)
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual(header(reply, "output"), "fake ran it", reply)
        self.assertEqual(header(reply, "actionid"), "c1", reply)
        self.assertEqual(upstream.messages()[-1], f"Action: Command\r\nCommand: {sent}\r\nActionID: c1")

    async def assert_command_refused(self, text: str, user: str = "writer", secret: str = WRITER_SECRET) -> str:
        """`text` is refused with an AMI error and nothing reaches Asterisk."""
        raw = build(("Action", "Command"), ("Command", text), ("ActionID", "c1"))
        return await self.assert_refused(raw, "c1", user, secret)


class ConnectOnTests(LinkTestCase):
    ENABLED = ("connect",)

    async def test_write_login_connects_to_a_club_node(self) -> None:
        await self.assert_passed("rpt cmd 1999 ilink 3 1998", "rpt cmd 1999 ilink 3 1998")

    async def test_write_login_connects_to_an_explicit_target(self) -> None:
        await self.assert_passed("rpt cmd 1999 ilink 3 1997", "rpt cmd 1999 ilink 3 1997")

    async def test_whitespace_is_collapsed_and_the_collapsed_text_is_sent(self) -> None:
        await self.assert_passed("  rpt   cmd 1999  ilink 3    1998 ", "rpt cmd 1999 ilink 3 1998")

    async def test_target_not_in_the_list_is_refused(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1995")
        self.assertIn("1995", header(reply, "message") or "")

    async def test_command_for_another_node_is_refused(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1998 ilink 3 1996")
        self.assertIn("not a local node", header(reply, "message") or "")

    async def test_read_login_is_refused_an_enabled_command(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1998", "viewer", VIEWER_SECRET)
        self.assertIn("read-only", header(reply, "message") or "")

    async def test_connect_on_does_not_allow_the_other_link_codes(self) -> None:
        for code in ("13", "1", "11"):
            with self.subTest(code=code):
                await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998")

    async def test_near_misses_are_refused(self) -> None:
        for text in (
            "rpt cmd 1999 ilink 3 1998 1996",   # a trailing extra word
            "rpt cmd 1999 ilink 3",             # no target
            "rpt cmd 1999 ilink 2 1998",        # monitor: not this gate's yet
            "rpt cmd 1999 ilink 6",             # disconnect all: not this gate's yet
            "RPT CMD 1999 ILINK 3 1998",        # matching is exact, case included
            "rpt cmd 1999 ilink 3 01998",       # node numbers compare as written
            "rpt cmd 1999 ilink 3 \uff11\uff19\uff19\uff18",  # full-width digits
            "rpt cmd 1999 ilink 3 1998; core restart now",
            "",
        ):
            with self.subTest(text=text):
                await self.assert_command_refused(text)

    async def test_command_without_a_command_header_is_refused(self) -> None:
        await self.assert_refused(build(("Action", "Command"), ("ActionID", "c1")), "c1", "writer", WRITER_SECRET)

    async def test_only_the_checked_text_and_action_id_go_upstream(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        reply = await client.request(
            ("action", "command"), ("X-Extra", "smuggled"), ("command", "rpt cmd 1999 ilink 3 1998"), ("ActionID", "c2")
        )
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual(upstream.messages()[-1], "Action: Command\r\nCommand: rpt cmd 1999 ilink 3 1998\r\nActionID: c2")

    async def test_allowed_command_is_logged(self) -> None:
        await self.assert_passed("rpt cmd 1999  ilink 3 1998", "rpt cmd 1999 ilink 3 1998")
        out = await self.stop_gate()
        self.assertIn(
            'allowed: login="writer" source=127.0.0.1 command="rpt cmd 1999 ilink 3 1998" reason="connect"', out
        )

    async def test_refused_command_is_logged_with_its_reason(self) -> None:
        await self.assert_command_refused("rpt cmd 1999 ilink 3 1995")
        out = await self.stop_gate()
        self.assertIn(
            'refused: login="writer" source=127.0.0.1 action="Command" command="rpt cmd 1999 ilink 3 1995"'
            ' reason="1995 is not in connect targets"',
            out,
        )


class ConnectPermanentOnTests(LinkTestCase):
    ENABLED = ("connect_permanent",)

    async def test_write_login_connects_permanently(self) -> None:
        await self.assert_passed("rpt cmd 1999 ilink 13 1998", "rpt cmd 1999 ilink 13 1998")

    async def test_other_link_codes_are_refused(self) -> None:
        for code in ("3", "1", "11"):
            with self.subTest(code=code):
                await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998")


class DisconnectOnTests(LinkTestCase):
    ENABLED = ("disconnect",)

    async def test_write_login_disconnects_with_either_code(self) -> None:
        for code in ("1", "11"):
            with self.subTest(code=code):
                await self.assert_passed(f"rpt cmd 1999 ilink {code} 1998", f"rpt cmd 1999 ilink {code} 1998")

    async def test_connect_codes_are_refused(self) -> None:
        for code in ("3", "13"):
            with self.subTest(code=code):
                await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998")


class AllOffTests(LinkTestCase):
    ENABLED = ()

    async def test_every_link_command_is_refused_when_its_section_is_off(self) -> None:
        for code, section in (("3", "connect"), ("13", "connect_permanent"), ("1", "disconnect"), ("11", "disconnect")):
            with self.subTest(code=code):
                reply = await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998")
                self.assertEqual(header(reply, "message"), f"{section} is not enabled")

    async def test_read_login_is_refused_a_command_whose_section_is_off(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1998", "viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "login is read-only")

    async def test_uptime_is_refused_when_its_section_is_off(self) -> None:
        for text in ("core show uptime", "core show uptime seconds"):
            with self.subTest(text=text):
                await self.assert_command_refused(text, "viewer", VIEWER_SECRET)

    async def test_refused_uptime_is_a_poll_and_not_logged(self) -> None:
        # SM-Elite asks every tenth poll; with the section off that would be a warning forever.
        await self.assert_command_refused("core show uptime seconds", "viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assertNotIn("uptime", out)


class EnabledLeftOutTests(LinkTestCase):
    def make_config(self, upstream_port: int) -> str:
        return link_config(upstream_port).replace("enabled = no\n", "")

    async def test_a_section_without_enabled_is_off(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1998")
        self.assertEqual(header(reply, "message"), "connect is not enabled")
        await self.assert_command_refused("core show uptime", "viewer", VIEWER_SECRET)


class EverythingOnTests(LinkTestCase):
    ENABLED = (*LINK_SECTIONS, "uptime")

    async def test_dangerous_commands_are_refused_even_with_every_section_on(self) -> None:
        for text in ("database put a b c", "rpt restart", "core restart now", "rpt fun 1999 *31998"):
            with self.subTest(text=text):
                await self.assert_command_refused(text)

    async def test_read_login_is_refused_every_link_command(self) -> None:
        for code in ("3", "13", "1", "11"):
            with self.subTest(code=code):
                await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998", "viewer", VIEWER_SECRET)

    async def test_uptime_passes_for_any_login(self) -> None:
        for user, secret in (("viewer", VIEWER_SECRET), ("writer", WRITER_SECRET)):
            for text in ("core show uptime", "core  show uptime seconds"):
                with self.subTest(user=user, text=text):
                    await self.assert_passed(text, " ".join(text.split()), user, secret)

    async def test_uptime_near_misses_are_refused(self) -> None:
        for text in ("core show uptime x", "core show version", "core show uptime seconds; core restart now"):
            with self.subTest(text=text):
                await self.assert_command_refused(text, "viewer", VIEWER_SECRET)

    async def test_allowed_uptime_is_a_poll_and_not_logged(self) -> None:
        await self.assert_passed("core show uptime seconds", "core show uptime seconds", "viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assertNotIn("uptime", out)


class LinkConfigTests(unittest.IsolatedAsyncioTestCase):
    """Start-up errors in the action sections. Each config is the good one, broken once."""

    def good(self) -> str:
        return link_config(5038, ("connect", "uptime"))

    async def assert_bad(self, text: str, *expect: str) -> None:
        code, out = await run_gate_to_exit(text)
        self.assertNotEqual(code, 0, out)
        for piece in expect:
            self.assertIn(piece, out)

    async def test_the_good_config_starts(self) -> None:
        # Guards the other tests: each must fail for its own change, not the base.
        gate = GateProcess(self.good())
        await gate.start()
        await gate.stop()

    async def test_bad_enabled_value_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("enabled = yes", "enabled = sure", 1), "[connect] enabled")

    async def test_enabled_section_without_targets_exits_non_zero(self) -> None:
        text = self.good().replace("enabled = yes\ntargets = club, 1997\n", "enabled = yes\n", 1)
        await self.assert_bad(text, "[connect]", "targets")

    async def test_enabled_section_without_local_nodes_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("local_nodes = 1999\n", ""), "local_nodes")

    async def test_club_target_without_a_club_list_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("club = 1998, 1996\n", ""), "club")

    async def test_unknown_target_word_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("targets = club, 1997", "targets = everyone", 1), "everyone")

    async def test_bad_node_number_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("local_nodes = 1999", "local_nodes = 1999, 19x9"), "local_nodes")

    async def test_targets_in_the_uptime_section_exits_non_zero(self) -> None:
        text = self.good().replace("[uptime]\nenabled = yes\n", "[uptime]\nenabled = yes\ntargets = club\n")
        await self.assert_bad(text, "[uptime]", "targets")

    async def test_unknown_setting_in_an_action_section_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("enabled = yes", "enabled = yes\ntarget = 1998", 1), "target")


if __name__ == "__main__":
    unittest.main()
