"""The read-only gate: login, the polls that pass, and everything else refused."""

from __future__ import annotations

import asyncio
import errno
import os
import socket
import textwrap
import unittest

from tests.harness import (
    TIMEOUT,
    GateProcess,
    UPSTREAM_SECRET,
    UPSTREAM_USER,
    VIEWER_SECRET,
    WRITER_SECRET,
    FakeAmi,
    GateTestCase,
    build,
    default_config,
    header,
    run_gate_to_exit,
    second_loopback_works,
)


class LoginTests(GateTestCase):
    async def test_gate_sends_an_ami_greeting(self) -> None:
        client = await self.client()
        self.assertTrue(client.banner.startswith("Asterisk Call Manager/"), client.banner)
        self.assertTrue(client.banner.endswith("\r\n"))

    async def test_login_succeeds_and_echoes_action_id(self) -> None:
        client = await self.client()
        reply = await client.login()
        self.assertEqual(header(reply, "response"), "Success")
        self.assertEqual(header(reply, "actionid"), "login-1")
        self.assertEqual(header(reply, "message"), "Authentication accepted")

    async def test_action_before_login_is_refused_and_nothing_goes_upstream(self) -> None:
        client = await self.client()
        reply = await client.request(("ACTION", "RptStatus"), ("COMMAND", "XStat"), ("NODE", "1999"), ("ActionID", "early"))
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "actionid"), "early")
        self.assertEqual(header(reply, "message"), "Authentication Required")
        self.assertEqual(self.fake.connections, [])

    async def test_wrong_secret_is_refused_and_closed(self) -> None:
        client = await self.client()
        reply = await client.login("viewer", "not-the-secret")
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "message"), "Authentication failed")
        self.assertEqual(header(reply, "actionid"), "login-1")
        self.assertTrue(await client.closed())
        self.assertEqual(self.fake.connections, [])

    async def test_unknown_login_gets_the_same_refusal(self) -> None:
        client = await self.client()
        reply = await client.login("nobody", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "Authentication failed")
        self.assertTrue(await client.closed())
        self.assertEqual(self.fake.connections, [])

    @unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
    async def test_source_not_on_the_login_list_gets_the_same_refusal(self) -> None:
        client = await self.client(source="127.0.0.2")
        reply = await client.login("viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "Authentication failed")
        self.assertTrue(await client.closed())
        self.assertEqual(self.fake.connections, [])

    @unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
    async def test_source_inside_a_permitted_cidr_logs_in(self) -> None:
        client = await self.client(source="127.0.0.2")
        reply = await client.login("writer", WRITER_SECRET)
        self.assertEqual(header(reply, "response"), "Success", reply)

    async def test_client_login_is_never_sent_upstream(self) -> None:
        _, upstream = await self.logged_in()
        first = upstream.messages()[0]
        self.assertEqual(header(first, "action"), "Login")
        self.assertEqual(header(first, "username"), UPSTREAM_USER)
        self.assertEqual(header(first, "secret"), UPSTREAM_SECRET)
        self.assertNotIn(b"viewer", upstream.received)
        self.assertNotIn(VIEWER_SECRET.encode(), upstream.received)

    async def test_upstream_banner_and_login_reply_never_reach_the_client(self) -> None:
        client, upstream = await self.logged_in()
        reply = await client.request(("Action", "Ping"), ("ActionID", "p1"))
        self.assertEqual(header(reply, "actionid"), "p1")
        self.assertNotIn("Asterisk Call Manager", reply)

    async def test_each_client_gets_its_own_upstream_session(self) -> None:
        await self.logged_in()
        await self.logged_in()
        self.assertEqual(len(self.fake.connections), 2)

    async def test_second_login_on_a_session_is_refused(self) -> None:
        client, upstream = await self.logged_in()
        reply = await client.login()
        self.assertEqual(header(reply, "response"), "Error")
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])

    async def test_upstream_refusing_the_gate_login_fails_the_client_login(self) -> None:
        self.fake.accept_login = False
        client = await self.client()
        reply = await client.login()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "actionid"), "login-1")
        self.assertTrue(await client.closed())
        out = await self.stop_gate()
        self.assertIn("login failed", out)
        self.assertNotIn(UPSTREAM_SECRET, out)
        self.assertNotIn(VIEWER_SECRET, out)

    async def test_too_many_messages_before_login_closes_the_connection(self) -> None:
        client = await self.client()
        for n in range(5):
            reply = await client.request(("Action", "Ping"), ("ActionID", str(n)))
            self.assertEqual(header(reply, "message"), "Authentication Required")
        client.send(("Action", "Ping"))
        self.assertTrue(await client.closed())

    async def test_logoff_before_login_says_goodbye_and_closes(self) -> None:
        client = await self.client()
        reply = await client.request(("Action", "Logoff"))
        self.assertEqual(header(reply, "response"), "Goodbye")
        self.assertTrue(await client.closed())


class UpstreamDownTests(GateTestCase):
    def make_config(self, upstream_port: int) -> str:
        # A port that was free a moment ago, so the gate's upstream connect is
        # refused rather than reaching the fake.
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            free = probe.getsockname()[1]
        return default_config(free)

    async def test_unreachable_asterisk_fails_the_client_login(self) -> None:
        client = await self.client()
        reply = await client.login()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "actionid"), "login-1")
        self.assertTrue(await client.closed())
        out = await self.stop_gate()
        self.assertIn("login failed", out)
        self.assertNotIn(UPSTREAM_SECRET, out)


class OverlongBannerTests(GateTestCase):
    async def test_an_overlong_banner_fails_the_login_as_asterisk_not_available(self) -> None:
        # Past the gate's 1,000,000-byte limit on a line from Asterisk, with no line end.
        self.fake.banner = b"Asterisk Call Manager/" + b"x" * 1_100_000
        client = await self.client()
        reply = await client.login()
        self.assertEqual(header(reply, "response"), "Error", reply)
        self.assertEqual(header(reply, "message"), "Asterisk is not available", reply)
        self.assertEqual(header(reply, "actionid"), "login-1", reply)
        self.assertTrue(await client.closed())
        # The gate keeps running: once Asterisk's banner is right again, a dashboard logs in.
        self.fake.banner = FakeAmi.BANNER
        await self.logged_in()
        out = await self.stop_gate()
        self.assertIn("login failed", out)
        self.assertNotIn("Traceback", out)


class PassThroughTests(GateTestCase):
    async def test_rpt_status_reaches_asterisk_and_the_reply_comes_back_unchanged(self) -> None:
        client, upstream = await self.logged_in()
        client.send_raw(b"ACTION: RptStatus\r\nCOMMAND: XStat\r\nNODE: 1999\r\nActionID: s1\r\n\r\n")
        reply = await client.read()
        self.assertEqual(reply.encode(), FakeAmi.RPT_STATUS_BODY + b"ActionID: s1\r\n\r\n")
        self.assertEqual(upstream.messages()[1], "ACTION: RptStatus\r\nCOMMAND: XStat\r\nNODE: 1999\r\nActionID: s1")

    async def test_every_poll_passes_for_a_read_login(self) -> None:
        client, upstream = await self.logged_in()
        for action in ("Ping", "Events", "RptLocalNodes", "RptStatus"):
            with self.subTest(action=action):
                reply = await client.request(("Action", action), ("ActionID", action))
                self.assertEqual(header(reply, "response"), "Success", reply)
                self.assertEqual(header(reply, "actionid"), action)
        self.assertEqual(upstream.actions(), ["Login", "Ping", "Events", "RptLocalNodes", "RptStatus"])

    async def test_header_names_and_action_names_are_case_insensitive(self) -> None:
        client, upstream = await self.logged_in()
        reply = await client.request(("aCtIoN", "pInG"), ("actionid", "c1"))
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual(upstream.actions()[-1], "pInG")

    async def test_logoff_is_forwarded_and_the_session_closes(self) -> None:
        client, upstream = await self.logged_in()
        client.send_raw(b"ACTION: Logoff\r\n\r\n")
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Goodbye")
        self.assertTrue(await client.closed())
        self.assertEqual(upstream.actions()[-1], "Logoff")

    async def test_events_from_asterisk_reach_the_client_unchanged(self) -> None:
        client, upstream = await self.logged_in()
        event = b"Event: FullyBooted\r\nPrivilege: system,all\r\nStatus: Fully Booted\r\n\r\n"
        upstream.send(event)
        self.assertEqual((await client.read()).encode(), event)

    async def test_client_disconnect_closes_the_upstream_session(self) -> None:
        client, upstream = await self.logged_in()
        await client.close()
        await asyncio.wait_for(upstream.closed.wait(), TIMEOUT)

    async def test_asterisk_disconnect_closes_the_client(self) -> None:
        client, upstream = await self.logged_in()
        upstream.writer.close()
        self.assertTrue(await client.closed())

    async def test_lf_only_line_endings_are_accepted(self) -> None:
        client, upstream = await self.logged_in()
        client.send_raw(b"Action: Ping\nActionID: lf\n\n")
        reply = await client.read()
        self.assertEqual(header(reply, "actionid"), "lf")
        self.assertEqual(upstream.messages()[-1], "Action: Ping\r\nActionID: lf")


class RefusalTests(GateTestCase):
    """Refusals use the write login, with every action section off (none is in this config)."""

    async def assert_refused(self, raw: bytes, action_id: str | None = "r1") -> str:
        return await super().assert_refused(raw, action_id, "writer", WRITER_SECRET)

    async def test_command_is_refused_even_for_a_write_login(self) -> None:
        for command in ("core restart now", "rpt restart", "database put a b c", "rpt cmd 1999 ilink 3 1998"):
            with self.subTest(command=command):
                await self.assert_refused(build(("Action", "Command"), ("Command", command), ("ActionID", "r1")))

    async def test_unknown_action_is_refused(self) -> None:
        await self.assert_refused(build(("Action", "Originate"), ("Channel", "Local/1@x"), ("ActionID", "r1")))

    async def test_message_without_an_action_is_refused(self) -> None:
        await self.assert_refused(build(("Command", "core restart now"), ("ActionID", "r1")))

    async def test_refused_without_action_id_has_none(self) -> None:
        reply = await self.assert_refused(build(("Action", "Originate")), action_id=None)
        self.assertNotIn("ActionID", reply)


class HardeningTests(GateTestCase):
    async def assert_refused(self, raw: bytes, action_id: str | None = "h1") -> str:
        return await super().assert_refused(raw, action_id)

    async def test_cr_inside_a_header_value_is_refused(self) -> None:
        await self.assert_refused(b"Action: Ping\r\nActionID: h1\r\nX: a\rAction: Command\r\n\r\n")

    async def test_line_without_a_colon_is_refused(self) -> None:
        await self.assert_refused(b"Action: RptStatus\r\nActionID: h1\r\nNODE: 1999\ncore restart now\r\n\r\n")

    async def test_duplicate_action_headers_are_refused(self) -> None:
        await self.assert_refused(b"Action: Ping\r\nActionID: h1\r\naction: Command\r\nCommand: core restart now\r\n\r\n")

    async def test_duplicate_command_headers_are_refused(self) -> None:
        await self.assert_refused(b"Action: RptStatus\r\nActionID: h1\r\nCommand: XStat\r\nCOMMAND: SawStat\r\nNODE: 1999\r\n\r\n")

    async def test_control_characters_are_refused(self) -> None:
        await self.assert_refused(b"Action: Ping\r\nActionID: h1\r\nX: a\x00b\r\n\r\n")

    async def test_invalid_utf8_is_refused(self) -> None:
        await self.assert_refused(b"Action: Ping\r\nActionID: h1\r\nX: \xff\xfe\r\n\r\n")

    async def test_smuggled_second_message_is_judged_on_its_own(self) -> None:
        client, upstream = await self.logged_in()
        client.send_raw(b"Action: Ping\r\nActionID: a\r\n\r\nAction: Command\r\nCommand: core restart now\r\nActionID: b\r\n\r\n")
        replies = {header(r, "actionid"): r for r in [await client.read(), await client.read()]}
        self.assertEqual(header(replies["a"], "response"), "Success")
        self.assertEqual(header(replies["b"], "response"), "Error")
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping", "Ping"])

    async def test_overlong_line_is_refused_and_closed(self) -> None:
        client, upstream = await self.logged_in()
        client.send_raw(b"Action: Ping\r\nActionID: long\r\nX: " + b"a" * 2000 + b"\r\n\r\n")
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "actionid"), "long")
        self.assertTrue(await client.closed())
        self.assertEqual(upstream.actions(), ["Login"])

    async def test_oversize_message_is_refused_and_closed(self) -> None:
        client, upstream = await self.logged_in()
        client.send_raw(b"Action: Ping\r\nActionID: big\r\n" + b"X: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n" * 400)
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "actionid"), "big")
        self.assertTrue(await client.closed())
        self.assertEqual(upstream.actions(), ["Login"])

    async def test_oversize_before_login_is_refused_and_closed(self) -> None:
        client = await self.client()
        client.send_raw(b"Action: Login\r\n" + b"X: " + b"a" * 20000)
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertTrue(await client.closed())
        self.assertEqual(self.fake.connections, [])


class LoggingTests(GateTestCase):
    async def test_login_success_is_logged_with_name_and_source(self) -> None:
        await self.logged_in()
        out = await self.stop_gate()
        line = next(l for l in out.splitlines() if "login" in l and "viewer" in l)
        self.assertIn("127.0.0.1", line)
        self.assertIn("accepted", line)

    async def test_login_failures_are_logged_with_the_reason(self) -> None:
        client = await self.client()
        await client.login("viewer", "not-the-secret")
        client = await self.client()
        await client.login("nobody", "whatever")
        out = await self.stop_gate()
        failures = [l for l in out.splitlines() if "login" in l and "refused" in l]
        self.assertEqual(len(failures), 2, out)
        self.assertIn("viewer", failures[0])
        self.assertIn("wrong secret", failures[0])
        self.assertIn("nobody", failures[1])
        self.assertIn("unknown login", failures[1])

    @unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
    async def test_wrong_source_is_logged_as_such(self) -> None:
        client = await self.client(source="127.0.0.2")
        await client.login("viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assertTrue(any("127.0.0.2" in l and "source not permitted" in l for l in out.splitlines()), out)

    async def test_client_text_cannot_forge_log_fields(self) -> None:
        client = await self.client()
        await client.login("viewer source=192.0.2.9 reason=ok", "x")
        client = await self.client()
        await client.login()
        await client.request(("Action", "Command"), ("Command", 'x" reason="allowed'), ("ActionID", "f"))
        out = await self.stop_gate()
        # The forged fields stay inside the quoted value; the real ones follow it.
        self.assertIn('login="viewer source=192.0.2.9 reason=ok" source=127.0.0.1 ', out)
        self.assertIn('command="x\\" reason=\\"allowed" reason=', out)

    async def test_refused_actions_are_logged(self) -> None:
        client, _ = await self.logged_in()
        await client.request(("Action", "Command"), ("Command", "core restart now"), ("ActionID", "x"))
        out = await self.stop_gate()
        line = next(l for l in out.splitlines() if "core restart now" in l)
        self.assertIn("refused", line)
        self.assertIn("viewer", line)
        self.assertIn("127.0.0.1", line)

    async def test_polls_are_not_logged(self) -> None:
        client, _ = await self.logged_in()
        for action in ("Ping", "RptStatus", "RptLocalNodes", "Events"):
            await client.request(("Action", action), ("ActionID", "q"))
        out = await self.stop_gate()
        for action in ("Ping", "RptStatus", "RptLocalNodes", "Events"):
            self.assertNotIn(action, out)

    async def test_secrets_never_appear_in_output(self) -> None:
        await self.logged_in()
        client = await self.client()
        await client.login("viewer", "client-Supplied-wrong-S3cret")
        out = await self.stop_gate()
        for secret in (UPSTREAM_SECRET, VIEWER_SECRET, "client-Supplied-wrong-S3cret"):
            self.assertNotIn(secret, out)

    async def test_log_injection_through_a_login_name_is_refused(self) -> None:
        client = await self.client()
        client.send_raw(b"Action: Login\r\nUsername: evil\rlogin viewer accepted\r\nSecret: x\r\n\r\n")
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertTrue(await client.closed())
        out = await self.stop_gate()
        self.assertNotIn("accepted", out)
        self.assertNotIn("\r", out)
        self.assertIn('login refused: login="" source=127.0.0.1 reason="malformed', out)


class ConfigTests(unittest.IsolatedAsyncioTestCase):
    BASE = textwrap.dedent(f"""\
        [general]
        listen = 127.0.0.1
        port = 0
        upstream_host = 127.0.0.1
        upstream_port = 5038
        upstream_username = {UPSTREAM_USER}
        upstream_secret = {{secret}}

        [login:viewer]
        secret = {VIEWER_SECRET}
        permit = 127.0.0.1
        mode = read
        """)

    async def assert_bad(self, text: str, *expect: str) -> str:
        code, out = await run_gate_to_exit(text)
        self.assertNotEqual(code, 0, out)
        for piece in expect:
            self.assertIn(piece, out)
        return out

    async def test_missing_upstream_secret_exits_non_zero(self) -> None:
        text = self.BASE.format(secret="x").replace("upstream_secret = x\n", "")
        await self.assert_bad(text, "upstream_secret")

    async def test_login_without_a_secret_exits_non_zero(self) -> None:
        await self.assert_bad(self.BASE.format(secret="x").replace(f"secret = {VIEWER_SECRET}\n", ""), "login:viewer")

    async def test_bad_permit_address_exits_non_zero(self) -> None:
        await self.assert_bad(self.BASE.format(secret="x").replace("permit = 127.0.0.1", "permit = 192.0.2.300"), "permit")

    async def test_bad_mode_exits_non_zero(self) -> None:
        await self.assert_bad(self.BASE.format(secret="x").replace("mode = read", "mode = admin"), "mode")

    async def test_unknown_section_exits_non_zero(self) -> None:
        await self.assert_bad(self.BASE.format(secret="x") + "\n[conect]\nenabled = yes\n", "conect")

    async def test_unknown_setting_exits_non_zero(self) -> None:
        await self.assert_bad(self.BASE.format(secret="x").replace("mode = read", "mode = read\nmdoe = write"), "mdoe")

    async def test_no_logins_exits_non_zero(self) -> None:
        text = self.BASE.format(secret="x").split("[login:viewer]")[0]
        await self.assert_bad(text, "login")

    async def test_empty_config_exits_non_zero(self) -> None:
        code, out = await run_gate_to_exit("")
        self.assertNotEqual(code, 0, out)

    async def test_percent_in_a_secret_is_fine(self) -> None:
        # The default upstream secret contains "%", which configparser's
        # default interpolation would reject.
        self.assertIn("%", UPSTREAM_SECRET)
        gate = GateProcess(default_config(5038))
        await gate.start()
        await gate.stop()

    async def test_malformed_lines_never_echo_a_secret(self) -> None:
        text = self.BASE.format(secret="upstream-Hidden-S3cret").replace(
            "upstream_secret", "upstream_secret upstream-Hidden-S3cret\nbroken line upstream-Hidden-S3cret\nupstream_secret"
        )
        out = await self.assert_bad(text)
        self.assertNotIn("Hidden-S3cret", out)

    async def test_duplicate_setting_never_echoes_a_secret(self) -> None:
        text = self.BASE.format(secret="upstream-Hidden-S3cret") + "\n"
        text = text.replace("upstream_secret = upstream-Hidden-S3cret\n",
                            "upstream_secret = upstream-Hidden-S3cret\nupstream_secret = upstream-Hidden-S3cret\n")
        out = await self.assert_bad(text)
        self.assertNotIn("Hidden-S3cret", out)

    # A comment after a secret is refused, not silently cut off the secret.
    async def test_comment_after_the_upstream_secret_exits_non_zero(self) -> None:
        out = await self.assert_bad(self.BASE.format(secret="upstream-Hidden-S3cret ; from manager.conf"), "upstream_secret")
        self.assertNotIn("Hidden-S3cret", out)

    async def test_comment_after_a_login_secret_exits_non_zero(self) -> None:
        text = self.BASE.format(secret="x").replace(f"secret = {VIEWER_SECRET}\n", "secret = viewer-Hidden-S3cret ; note\n")
        out = await self.assert_bad(text, "login:viewer", "secret")
        self.assertNotIn("Hidden-S3cret", out)


class ListenFailureTests(unittest.IsolatedAsyncioTestCase):
    async def test_an_address_the_machine_lacks_exits_1_with_the_os_reason(self) -> None:
        # At boot a tailnet address may not exist yet; the line must say so.
        text = default_config(5038).replace("listen = 127.0.0.1", "listen = 192.0.2.10").replace("port = 0", "port = 5038")
        code, out = await run_gate_to_exit(text)
        self.assertEqual(code, 1, out)
        self.assertIn(f"cannot listen on 192.0.2.10:5038: {os.strerror(errno.EADDRNOTAVAIL)}", out)
        self.assertNotIn("None", out)

    async def test_a_port_in_use_exits_1_with_the_os_reason(self) -> None:
        with socket.socket() as taken:
            taken.bind(("127.0.0.1", 0))
            taken.listen()
            port = taken.getsockname()[1]
            code, out = await run_gate_to_exit(default_config(5038).replace("port = 0", f"port = {port}"))
        self.assertEqual(code, 1, out)
        self.assertIn(f"cannot listen on 127.0.0.1:{port}:", out)
        self.assertIn(os.strerror(errno.EADDRINUSE).lower(), out.lower())
        self.assertNotIn("None", out)


class PlaceholderSecretTests(unittest.IsolatedAsyncioTestCase):
    """The example's CHANGE-ME secrets are public; a gate must not run on one."""

    async def assert_placeholder_refused(self, text: str, where: str) -> None:
        code, out = await run_gate_to_exit(text)
        self.assertEqual(code, 2, out)
        self.assertIn(f"config error: {where} is still the example's placeholder", out)
        self.assertNotIn("CHANGE-ME", out)

    async def test_a_placeholder_login_secret_exits_2(self) -> None:
        text = default_config(5038).replace(f"secret = {WRITER_SECRET}", "secret = CHANGE-ME-writer-secret")
        await self.assert_placeholder_refused(text, "[login:writer] secret")

    async def test_a_placeholder_upstream_secret_exits_2(self) -> None:
        text = default_config(5038).replace(UPSTREAM_SECRET, "CHANGE-ME-upstream-secret")
        await self.assert_placeholder_refused(text, "[general] upstream_secret")


class SecretContainingPlaceholderTests(GateTestCase):
    def make_config(self, upstream_port: int) -> str:
        return default_config(upstream_port).replace(f"secret = {VIEWER_SECRET}", "secret = not-CHANGE-ME")

    async def test_only_a_secret_that_starts_with_the_placeholder_is_refused(self) -> None:
        await self.logged_in("viewer", "not-CHANGE-ME")


class InlineCommentTests(GateTestCase):
    def make_config(self, upstream_port: int) -> str:
        # Asterisk-style "; note" after a value is a comment; a ";" with no
        # space before it stays part of the value.
        return default_config(upstream_port).replace(
            f"secret = {VIEWER_SECRET}\npermit = 127.0.0.1\n",
            "secret = view;er\npermit = 127.0.0.1 ; this machine only\n",
        )

    async def test_semicolon_after_whitespace_starts_a_comment(self) -> None:
        client = await self.client()
        reply = await client.login("viewer", "view;er")
        self.assertEqual(header(reply, "response"), "Success", reply)


if __name__ == "__main__":
    unittest.main()
