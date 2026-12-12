"""Telling a repeater to dial: link commands for write logins, and uptime.

The other read-only polls, [status] and [rx_audio_stats], are in test_status_commands.
"""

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

# The gate's action sections, duplicated on purpose: tests don't import the gate.
# Link sections take targets; the rest take only `enabled`.
LINK_SECTIONS = ("connect", "connect_permanent", "monitor", "monitor_permanent", "local_monitor", "disconnect")
SWITCH_SECTIONS = ("disconnect_all", "dtmf", "uptime", "status", "rx_audio_stats")


def link_config(
    upstream_port: int, enabled: tuple[str, ...] = (), targets: str = "club, 1997", exclude: str | None = None
) -> str:
    """The default config plus local node 1999, club and outside lists, and every action section.

    With `exclude`, every link section also gets that `exclude` line.
    """
    text = default_config(upstream_port).replace(
        "[login:viewer]", "local_nodes = 1999\nclub = 1998, 1996\noutside = 1995\n\n[login:viewer]"
    )
    for section in LINK_SECTIONS:
        on = "yes" if section in enabled else "no"
        text += f"\n[{section}]\nenabled = {on}\ntargets = {targets}\n"
        if exclude is not None:
            text += f"exclude = {exclude}\n"
    for section in SWITCH_SECTIONS:
        on = "yes" if section in enabled else "no"
        text += f"\n[{section}]\nenabled = {on}\n"
    return text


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
            "rpt cmd 1999 ilink 2 1998",        # monitor: its section is off here
            "rpt cmd 1999 ilink 6",             # disconnect all: its section is off here
            "rpt cmd 1999 ilink 4 1998",        # command mode: no section allows it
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


class MonitorOnTests(LinkTestCase):
    ENABLED = ("monitor",)

    async def test_write_login_monitors(self) -> None:
        await self.assert_passed("rpt cmd 1999 ilink 2 1998", "rpt cmd 1999 ilink 2 1998")

    async def test_other_link_codes_are_refused(self) -> None:
        for code in ("3", "12", "8", "18"):
            with self.subTest(code=code):
                await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998")


class MonitorPermanentOnTests(LinkTestCase):
    ENABLED = ("monitor_permanent",)

    async def test_write_login_monitors_permanently(self) -> None:
        await self.assert_passed("rpt cmd 1999 ilink 12 1998", "rpt cmd 1999 ilink 12 1998")

    async def test_other_link_codes_are_refused(self) -> None:
        for code in ("2", "13", "8", "18"):
            with self.subTest(code=code):
                await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998")


class LocalMonitorOnTests(LinkTestCase):
    ENABLED = ("local_monitor",)

    async def test_write_login_local_monitors_with_either_code(self) -> None:
        for code in ("8", "18"):
            with self.subTest(code=code):
                await self.assert_passed(f"rpt cmd 1999 ilink {code} 1998", f"rpt cmd 1999 ilink {code} 1998")

    async def test_other_link_codes_are_refused(self) -> None:
        for code in ("2", "12", "3"):
            with self.subTest(code=code):
                await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998")


class OutsideTargetTests(LinkTestCase):
    def make_config(self, upstream_port: int) -> str:
        return link_config(upstream_port, ("connect",), targets="club, outside")

    async def test_outside_node_on_the_list_is_allowed(self) -> None:
        await self.assert_passed("rpt cmd 1999 ilink 3 1995", "rpt cmd 1999 ilink 3 1995")

    async def test_club_node_is_still_allowed(self) -> None:
        await self.assert_passed("rpt cmd 1999 ilink 3 1998", "rpt cmd 1999 ilink 3 1998")

    async def test_node_on_no_list_is_refused(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1997")
        self.assertEqual(header(reply, "message"), "1997 is not in connect targets")


class OutsideAndExplicitTargetTests(LinkTestCase):
    def make_config(self, upstream_port: int) -> str:
        return link_config(upstream_port, ("connect",), targets="outside 1997")

    async def test_outside_and_explicit_nodes_are_allowed(self) -> None:
        for target in ("1995", "1997"):
            with self.subTest(target=target):
                await self.assert_passed(f"rpt cmd 1999 ilink 3 {target}", f"rpt cmd 1999 ilink 3 {target}")

    async def test_club_node_is_refused_when_club_is_not_named(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1998")
        self.assertEqual(header(reply, "message"), "1998 is not in connect targets")


class OutsideNotTargetedTests(LinkTestCase):
    ENABLED = ("connect",)

    async def test_outside_node_is_refused_when_outside_is_not_named(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1995")
        self.assertEqual(header(reply, "message"), "1995 is not in connect targets")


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


class DisconnectAllOnTests(LinkTestCase):
    ENABLED = ("disconnect_all",)

    async def test_write_login_disconnects_all(self) -> None:
        await self.assert_passed("rpt cmd  1999 ilink 6 ", "rpt cmd 1999 ilink 6")

    async def test_disconnect_all_with_a_target_is_refused(self) -> None:
        await self.assert_command_refused("rpt cmd 1999 ilink 6 1998")

    async def test_disconnect_all_near_misses_are_refused(self) -> None:
        for text in ("rpt cmd 1999 ilink 06", "rpt cmd 1999 ilink 6 6", "rpt cmd 1999 ilink", "rpt cmd ilink 6"):
            with self.subTest(text=text):
                await self.assert_command_refused(text)

    async def test_disconnect_codes_are_refused(self) -> None:
        for code in ("1", "11"):
            with self.subTest(code=code):
                await self.assert_command_refused(f"rpt cmd 1999 ilink {code} 1998")

    async def test_disconnect_all_for_another_node_is_refused(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1998 ilink 6")
        self.assertEqual(header(reply, "message"), "1998 is not a local node")

    async def test_read_login_is_refused_disconnect_all(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 6", "viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "login is read-only")

    async def test_disconnect_all_is_logged_allowed_and_refused(self) -> None:
        await self.assert_passed("rpt cmd 1999 ilink 6", "rpt cmd 1999 ilink 6")
        await self.assert_command_refused("rpt cmd 1998 ilink 6")
        out = await self.stop_gate()
        self.assertIn('allowed: login="writer" source=127.0.0.1 command="rpt cmd 1999 ilink 6" reason="disconnect_all"', out)
        self.assertIn(
            'refused: login="writer" source=127.0.0.1 action="Command" command="rpt cmd 1998 ilink 6"'
            ' reason="1998 is not a local node"',
            out,
        )


class DisconnectOnlyTests(LinkTestCase):
    ENABLED = ("disconnect",)

    async def test_disconnect_on_does_not_allow_disconnect_all(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 6")
        self.assertEqual(header(reply, "message"), "disconnect_all is not enabled")


class DtmfOnTests(LinkTestCase):
    ENABLED = ("dtmf",)

    async def test_write_login_sends_dtmf(self) -> None:
        await self.assert_passed("rpt fun  1999 *31998", "rpt fun 1999 *31998")

    async def test_every_dtmf_character_passes(self) -> None:
        await self.assert_passed("rpt fun 1999 0123456789*#ABCD", "rpt fun 1999 0123456789*#ABCD")

    async def test_32_digits_pass_and_33_are_refused(self) -> None:
        await self.assert_passed("rpt fun 1999 " + "1" * 32, "rpt fun 1999 " + "1" * 32)
        await self.assert_command_refused("rpt fun 1999 " + "1" * 33)

    async def test_dtmf_near_misses_are_refused(self) -> None:
        for text in (
            "rpt fun 1999",              # no digits
            "rpt fun 1999 *3 1998",      # a space inside the digits
            "rpt fun 1999 *3a",          # lower-case a-d are not DTMF here
            "rpt fun 1999 E",
            "rpt fun 1999 \uff11",       # a full-width digit
            "rpt fun 1999 1; core restart now",
            "rpt fun 01999 1",
            "RPT FUN 1999 1",
        ):
            with self.subTest(text=text):
                await self.assert_command_refused(text)

    async def test_dtmf_for_another_node_is_refused(self) -> None:
        reply = await self.assert_command_refused("rpt fun 1998 *31998")
        self.assertEqual(header(reply, "message"), "1998 is not a local node")

    async def test_read_login_is_refused_dtmf(self) -> None:
        reply = await self.assert_command_refused("rpt fun 1999 *31998", "viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "login is read-only")

    async def test_dtmf_does_not_allow_link_commands(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1998")
        self.assertEqual(header(reply, "message"), "connect is not enabled")

    async def test_dtmf_is_logged_allowed_and_refused(self) -> None:
        await self.assert_passed("rpt fun 1999 *31998", "rpt fun 1999 *31998")
        await self.assert_command_refused("rpt fun 1998 *31998")
        out = await self.stop_gate()
        self.assertIn('allowed: login="writer" source=127.0.0.1 command="rpt fun 1999 *31998" reason="dtmf"', out)
        self.assertIn(
            'refused: login="writer" source=127.0.0.1 action="Command" command="rpt fun 1998 *31998"'
            ' reason="1998 is not a local node"',
            out,
        )


class SeveralLocalNodesTests(LinkTestCase):
    """One gate serving two nodes: each is a valid `<local>`, and nothing else is."""

    def make_config(self, upstream_port: int) -> str:
        text = link_config(upstream_port, ("connect", "disconnect_all", "dtmf"))
        return text.replace("local_nodes = 1999\n", "local_nodes = 1999 1998\n")

    async def test_each_local_node_is_accepted_in_every_command_shape(self) -> None:
        for local in ("1999", "1998"):
            for text in (f"rpt cmd {local} ilink 3 1997", f"rpt cmd {local} ilink 6", f"rpt fun {local} *31997"):
                with self.subTest(text=text):
                    await self.assert_passed(text, text)

    async def test_any_other_node_is_refused_as_local(self) -> None:
        for text in ("rpt cmd 1997 ilink 3 1998", "rpt cmd 1997 ilink 6", "rpt fun 1997 *31998"):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text)
                self.assertEqual(header(reply, "message"), "1997 is not a local node")


class AllOffTests(LinkTestCase):
    ENABLED = ()

    async def test_every_command_is_refused_when_its_section_is_off(self) -> None:
        for text, section in (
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
        ):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text)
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
        for text, section in (
            ("rpt cmd 1999 ilink 3 1998", "connect"),
            ("rpt cmd 1999 ilink 6", "disconnect_all"),
            ("rpt fun 1999 1", "dtmf"),
        ):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text)
                self.assertEqual(header(reply, "message"), f"{section} is not enabled")
        await self.assert_command_refused("core show uptime", "viewer", VIEWER_SECRET)


class NoActionSectionsTests(LinkTestCase):
    def make_config(self, upstream_port: int) -> str:
        return default_config(upstream_port).replace("[login:viewer]", "local_nodes = 1999\n\n[login:viewer]")

    async def test_dtmf_is_off_when_its_section_is_left_out(self) -> None:
        reply = await self.assert_command_refused("rpt fun 1999 *31998")
        self.assertEqual(header(reply, "message"), "dtmf is not enabled")

    async def test_the_read_only_polls_are_off_when_their_sections_are_left_out(self) -> None:
        # Configs written before [status] and [rx_audio_stats] existed keep loading.
        for text, section in (
            ("core show version", "status"),
            ("rpt stats 1999", "status"),
            ("radio tune menu-support Y", "rx_audio_stats"),
        ):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text, "viewer", VIEWER_SECRET)
                self.assertEqual(header(reply, "message"), f"{section} is not enabled")


class AllButDtmfOnTests(LinkTestCase):
    ENABLED = tuple(s for s in (*LINK_SECTIONS, *SWITCH_SECTIONS) if s != "dtmf")

    async def test_dtmf_stays_off_with_every_other_section_on(self) -> None:
        reply = await self.assert_command_refused("rpt fun 1999 *31998")
        self.assertEqual(header(reply, "message"), "dtmf is not enabled")


class EverythingOnTests(LinkTestCase):
    ENABLED = (*LINK_SECTIONS, *SWITCH_SECTIONS)

    async def test_dangerous_commands_are_refused_even_with_every_section_on(self) -> None:
        for text in (
            "database put a b c",
            "rpt restart",
            "core restart now",
            "rpt cmd 1999 ilink 4 1998",
            "rpt cmd 1999 ilink 5",
            "rpt cmd 1999 ilink 6 1998",
            "rpt cmd 1999 cop 1",
            "rpt fun 1999 *31998; core restart now",
        ):
            with self.subTest(text=text):
                await self.assert_command_refused(text)

    async def test_read_login_is_refused_every_command(self) -> None:
        for text in (
            *(f"rpt cmd 1999 ilink {code} 1998" for code in ("3", "13", "2", "12", "8", "18", "1", "11")),
            "rpt cmd 1999 ilink 6",
            "rpt fun 1999 *31998",
        ):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text, "viewer", VIEWER_SECRET)
                self.assertEqual(header(reply, "message"), "login is read-only")

    async def test_uptime_passes_for_any_login(self) -> None:
        for user, secret in (("viewer", VIEWER_SECRET), ("writer", WRITER_SECRET)):
            for text in ("core show uptime", "core  show uptime seconds"):
                with self.subTest(user=user, text=text):
                    await self.assert_passed(text, " ".join(text.split()), user, secret)

    async def test_uptime_near_misses_are_refused(self) -> None:
        for text in ("core show uptime x", "core show uptimes", "core show uptime seconds; core restart now"):
            with self.subTest(text=text):
                await self.assert_command_refused(text, "viewer", VIEWER_SECRET)

    async def test_allowed_uptime_is_a_poll_and_not_logged(self) -> None:
        await self.assert_passed("core show uptime seconds", "core show uptime seconds", "viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assertNotIn("uptime", out)


class RefusalOutputTests(LinkTestCase):
    """A refused Command also carries its reason in Output:, where Allmon3 reads it."""

    ENABLED = ("connect",)

    def assert_reason(self, reply: str, reason: str) -> None:
        self.assertEqual(header(reply, "response"), "Error", reply)
        self.assertEqual(header(reply, "actionid"), "c1", reply)
        self.assertEqual(header(reply, "message"), reason, reply)
        self.assertEqual(header(reply, "output"), reason, reply)

    async def test_a_read_login_refused_a_command_gets_the_reason_in_output(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1998", "viewer", VIEWER_SECRET)
        self.assert_reason(reply, "login is read-only")

    async def test_a_target_not_in_the_list_gets_the_reason_in_output(self) -> None:
        self.assert_reason(await self.assert_command_refused("rpt cmd 1999 ilink 3 1995"), "1995 is not in connect targets")

    async def test_an_unknown_cli_command_gets_the_reason_in_output(self) -> None:
        self.assert_reason(await self.assert_command_refused("core restart now"), "Command not permitted by the gate")

    async def test_a_malformed_command_gets_the_reason_in_output(self) -> None:
        raw = build(("Action", "Command"), ("Command", "core show uptime"), ("Command", "core restart now"), ("ActionID", "c1"))
        reply = await self.assert_refused(raw, "c1", "writer", WRITER_SECRET)
        self.assert_reason(reply, "Duplicate Command header")

    async def test_a_command_before_login_gets_the_reason_in_output(self) -> None:
        client = await self.client()
        reply = await client.request(("Action", "Command"), ("Command", "core show uptime"), ("ActionID", "c1"))
        self.assert_reason(reply, "Authentication Required")

    async def test_a_lower_or_upper_case_command_without_an_action_id_gets_output(self) -> None:
        # Allmon3 sends "Action: COMMAND".
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        reply = await client.request(("Action", "COMMAND"), ("Command", "core restart now"))
        self.assertEqual(header(reply, "output"), "Command not permitted by the gate", reply)
        self.assertIsNone(header(reply, "actionid"), reply)
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])

    async def test_a_refused_unknown_action_has_no_output(self) -> None:
        raw = build(("Action", "Originate"), ("Channel", "Local/1@x"), ("ActionID", "c1"))
        reply = await self.assert_refused(raw, "c1", "writer", WRITER_SECRET)
        self.assertEqual(header(reply, "message"), "Action Originate not permitted by the gate", reply)
        self.assertIsNone(header(reply, "output"), reply)

    async def test_the_output_line_is_not_logged(self) -> None:
        await self.assert_command_refused("core restart now")
        out = await self.stop_gate()
        self.assertEqual(out.count("Command not permitted by the gate"), 1, out)


class AnyTargetTests(LinkTestCase):
    """`targets = any` with `exclude = club`: any node but the club's, for connect and disconnect."""

    def make_config(self, upstream_port: int) -> str:
        return link_config(upstream_port, ("connect", "disconnect"), targets="any", exclude="club")

    async def test_any_node_number_connects(self) -> None:
        for target in ("1995", "1997", "2000", "1", "9999999"):
            with self.subTest(target=target):
                await self.assert_passed(f"rpt cmd 1999 ilink 3 {target}", f"rpt cmd 1999 ilink 3 {target}")

    async def test_any_node_number_disconnects_with_either_code(self) -> None:
        for code in ("1", "11"):
            with self.subTest(code=code):
                await self.assert_passed(f"rpt cmd 1999 ilink {code} 1995", f"rpt cmd 1999 ilink {code} 1995")

    async def test_an_excluded_node_is_refused_and_never_reaches_asterisk(self) -> None:
        for text in ("rpt cmd 1999 ilink 3 1998", "rpt cmd 1999 ilink 1 1996", "rpt cmd 1999 ilink 11 1998"):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text)
                self.assertIn("is excluded from", header(reply, "message") or "")

    async def test_an_excluded_node_is_logged_with_its_reason(self) -> None:
        await self.assert_command_refused("rpt cmd 1999 ilink 3 1998")
        out = await self.stop_gate()
        self.assertIn('command="rpt cmd 1999 ilink 3 1998" reason="1998 is excluded from connect targets"', out)

    async def test_any_takes_only_plain_node_numbers_of_at_most_seven_digits(self) -> None:
        for target in ("12345678", "01995", "0", "\uff11\uff19\uff19\uff15"):
            with self.subTest(target=target):
                await self.assert_command_refused(f"rpt cmd 1999 ilink 3 {target}")

    async def test_any_still_needs_a_local_node(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1998 ilink 3 1995")
        self.assertIn("not a local node", header(reply, "message") or "")

    async def test_any_does_not_open_sections_that_are_off(self) -> None:
        for text in ("rpt cmd 1999 ilink 13 1995", "rpt cmd 1999 ilink 2 1995", "rpt cmd 1999 ilink 6"):
            with self.subTest(text=text):
                await self.assert_command_refused(text)

    async def test_read_login_is_refused_under_any(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 1995", "viewer", VIEWER_SECRET)
        self.assertIn("read-only", header(reply, "message") or "")


class ExcludeFromListedTargetsTests(LinkTestCase):
    """`exclude` subtracts from explicit targets and groups too."""

    def make_config(self, upstream_port: int) -> str:
        return link_config(upstream_port, ("connect",), targets="club, outside, 1997", exclude="1998, 1997")

    async def test_listed_nodes_not_excluded_pass(self) -> None:
        for target in ("1996", "1995"):
            with self.subTest(target=target):
                await self.assert_passed(f"rpt cmd 1999 ilink 3 {target}", f"rpt cmd 1999 ilink 3 {target}")

    async def test_excluded_nodes_are_refused(self) -> None:
        for target in ("1998", "1997"):
            with self.subTest(target=target):
                reply = await self.assert_command_refused(f"rpt cmd 1999 ilink 3 {target}")
                self.assertIn(f"{target} is excluded from connect targets", header(reply, "message") or "")

    async def test_a_node_on_no_list_is_still_refused_as_not_a_target(self) -> None:
        reply = await self.assert_command_refused("rpt cmd 1999 ilink 3 2000")
        self.assertIn("2000 is not in connect targets", header(reply, "message") or "")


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
        await self.assert_bad(self.good().replace("targets = club, 1997", "targets = everyone", 1), "everyone", "outside")

    async def test_outside_target_without_an_outside_list_exits_non_zero(self) -> None:
        text = self.good().replace("outside = 1995\n", "").replace("targets = club, 1997", "targets = outside", 1)
        await self.assert_bad(text, "[connect]", "outside")

    async def test_outside_target_in_a_section_that_is_off_is_still_checked(self) -> None:
        text = self.good().replace("outside = 1995\n", "").replace("targets = club, 1997", "targets = outside", 2)
        text = text.replace("targets = outside", "targets = club, 1997", 1)
        await self.assert_bad(text, "[connect_permanent]", "outside")

    async def test_bad_outside_node_number_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("outside = 1995", "outside = 1995, abc"), "outside", "abc")

    async def test_bad_node_number_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("local_nodes = 1999", "local_nodes = 1999, 19x9"), "local_nodes")

    async def test_switch_section_without_local_nodes_exits_non_zero(self) -> None:
        # [status] runs rpt stats and rpt lstats on a local node.
        for section in ("disconnect_all", "dtmf", "status"):
            with self.subTest(section=section):
                text = link_config(5038, (section,)).replace("local_nodes = 1999\n", "")
                await self.assert_bad(text, f"[{section}]", "local_nodes")

    async def test_sections_that_name_no_node_start_without_local_nodes(self) -> None:
        # start() raises if the gate exits on its config.
        for section in ("uptime", "rx_audio_stats"):
            with self.subTest(section=section):
                gate = GateProcess(link_config(5038, (section,)).replace("local_nodes = 1999\n", ""))
                await gate.start()
                await gate.stop()

    async def test_targets_in_a_switch_section_exits_non_zero(self) -> None:
        for section in ("disconnect_all", "dtmf", "status", "rx_audio_stats"):
            with self.subTest(section=section):
                text = self.good().replace(f"[{section}]\nenabled = no\n", f"[{section}]\nenabled = no\ntargets = club\n")
                await self.assert_bad(text, f"[{section}]", "targets")

    async def test_targets_in_the_uptime_section_exits_non_zero(self) -> None:
        text = self.good().replace("[uptime]\nenabled = yes\n", "[uptime]\nenabled = yes\ntargets = club\n")
        await self.assert_bad(text, "[uptime]", "targets")

    async def test_unknown_setting_in_an_action_section_exits_non_zero(self) -> None:
        await self.assert_bad(self.good().replace("enabled = yes", "enabled = yes\ntarget = 1998", 1), "target")

    async def test_any_alone_counts_as_targets(self) -> None:
        gate = GateProcess(link_config(5038, ("connect",), targets="any"))
        await gate.start()
        await gate.stop()

    async def test_exclude_naming_a_missing_group_exits_non_zero(self) -> None:
        text = link_config(5038, ("connect",), targets="any", exclude="outside").replace("outside = 1995\n", "")
        await self.assert_bad(text, "[connect]", "exclude", "outside")

    async def test_exclude_any_exits_non_zero(self) -> None:
        await self.assert_bad(link_config(5038, ("connect",), targets="any", exclude="any"), "[connect]", "exclude")

    async def test_bad_word_in_exclude_exits_non_zero(self) -> None:
        await self.assert_bad(link_config(5038, ("connect",), targets="any", exclude="nobody"), "exclude", "nobody")

    async def test_exclude_in_a_section_that_is_off_is_still_checked(self) -> None:
        text = link_config(5038, ("connect",), targets="any")
        text = text.replace("[monitor]\nenabled = no\ntargets = any\n", "[monitor]\nenabled = no\ntargets = any\nexclude = 19x8\n")
        await self.assert_bad(text, "[monitor]", "exclude")

    async def test_a_bad_target_beside_any_in_a_section_that_is_off_is_still_checked(self) -> None:
        text = link_config(5038, ("connect",), targets="any")
        text = text.replace("[monitor]\nenabled = no\ntargets = any\n", "[monitor]\nenabled = no\ntargets = any, everyone\n")
        await self.assert_bad(text, "[monitor]", "everyone")

    async def test_exclude_in_a_switch_section_exits_non_zero(self) -> None:
        text = self.good().replace("[dtmf]\nenabled = no\n", "[dtmf]\nenabled = no\nexclude = club\n")
        await self.assert_bad(text, "[dtmf]", "exclude")

    async def test_unknown_target_word_names_any_among_the_choices(self) -> None:
        await self.assert_bad(self.good().replace("targets = club, 1997", "targets = everyone", 1), "'any'")

    async def test_any_is_matched_without_regard_to_case(self) -> None:
        gate = GateProcess(link_config(5038, ("connect",), targets="ANY"))
        await gate.start()
        await gate.stop()

    async def test_exclude_any_says_any_is_not_allowed_there(self) -> None:
        await self.assert_bad(link_config(5038, ("connect",), targets="any", exclude="Any"), "[connect] exclude can't be 'any'")

    async def test_a_zero_padded_or_oversized_exclude_exits_non_zero(self) -> None:
        for node in ("01998", "12345678"):
            with self.subTest(node=node):
                await self.assert_bad(link_config(5038, ("connect",), targets="any", exclude=node), "exclude", node)

    async def test_a_zero_padded_node_in_a_group_named_by_exclude_exits_non_zero(self) -> None:
        # Excluding "01998" would leave the real 1998 linkable without a word; the group itself is refused.
        text = link_config(5038, ("connect",), targets="any", exclude="club").replace("club = 1998, 1996", "club = 01998, 1996")
        await self.assert_bad(text, "[general] club", "01998")


if __name__ == "__main__":
    unittest.main()
