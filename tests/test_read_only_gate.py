"""The read-only gate: login, the polls that pass, and everything else refused."""

from __future__ import annotations

import asyncio
import textwrap
import unittest

from tests.harness import (
    TIMEOUT,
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
    async def test_gate_sends_an_ami_greeting(self):
        client = await self.client()
        self.assertTrue(client.banner.startswith("Asterisk Call Manager/"), client.banner)
        self.assertTrue(client.banner.endswith("\r\n"))

    async def test_login_succeeds_and_echoes_action_id(self):
        client = await self.client()
        reply = await client.login()
        self.assertEqual(header(reply, "response"), "Success")
        self.assertEqual(header(reply, "actionid"), "login-1")
        self.assertEqual(header(reply, "message"), "Authentication accepted")

    async def test_action_before_login_is_refused_and_nothing_goes_upstream(self):
        client = await self.client()
        reply = await client.request(("ACTION", "RptStatus"), ("COMMAND", "XStat"), ("NODE", "1999"), ("ActionID", "early"))
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "actionid"), "early")
        self.assertEqual(header(reply, "message"), "Authentication Required")
        self.assertEqual(self.fake.connections, [])

    async def test_wrong_secret_is_refused_and_closed(self):
        client = await self.client()
        reply = await client.login("viewer", "not-the-secret")
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "message"), "Authentication failed")
        self.assertEqual(header(reply, "actionid"), "login-1")
        self.assertTrue(await client.closed())
        self.assertEqual(self.fake.connections, [])

    async def test_unknown_login_gets_the_same_refusal(self):
        client = await self.client()
        reply = await client.login("nobody", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "Authentication failed")
        self.assertTrue(await client.closed())
        self.assertEqual(self.fake.connections, [])

    @unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
    async def test_source_not_on_the_login_list_gets_the_same_refusal(self):
        client = await self.client(source="127.0.0.2")
        reply = await client.login("viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "Authentication failed")
        self.assertTrue(await client.closed())
        self.assertEqual(self.fake.connections, [])

    @unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
    async def test_source_inside_a_permitted_cidr_logs_in(self):
        client = await self.client(source="127.0.0.2")
        reply = await client.login("writer", WRITER_SECRET)
        self.assertEqual(header(reply, "response"), "Success", reply)

    async def test_client_login_is_never_sent_upstream(self):
        _, upstream = await self.logged_in()
        first = upstream.messages()[0]
        self.assertEqual(header(first, "action"), "Login")
        self.assertEqual(header(first, "username"), UPSTREAM_USER)
        self.assertEqual(header(first, "secret"), UPSTREAM_SECRET)
        self.assertNotIn(b"viewer", upstream.received)
        self.assertNotIn(VIEWER_SECRET.encode(), upstream.received)

    async def test_upstream_banner_and_login_reply_never_reach_the_client(self):
        client, upstream = await self.logged_in()
        reply = await client.request(("Action", "Ping"), ("ActionID", "p1"))
        self.assertEqual(header(reply, "actionid"), "p1")
        self.assertNotIn("Asterisk Call Manager", reply)

    async def test_each_client_gets_its_own_upstream_session(self):
        await self.logged_in()
        await self.logged_in()
        self.assertEqual(len(self.fake.connections), 2)

    async def test_second_login_on_a_session_is_refused(self):
        client, upstream = await self.logged_in()
        reply = await client.login()
        self.assertEqual(header(reply, "response"), "Error")
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])

    async def test_upstream_refusing_the_gate_login_fails_the_client_login(self):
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

    async def test_too_many_messages_before_login_closes_the_connection(self):
        client = await self.client()
        for n in range(5):
            reply = await client.request(("Action", "Ping"), ("ActionID", str(n)))
            self.assertEqual(header(reply, "message"), "Authentication Required")
        client.send(("Action", "Ping"))
        self.assertTrue(await client.closed())

    async def test_logoff_before_login_says_goodbye_and_closes(self):
        client = await self.client()
        reply = await client.request(("Action", "Logoff"))
        self.assertEqual(header(reply, "response"), "Goodbye")
        self.assertTrue(await client.closed())


class UpstreamDownTests(GateTestCase):
    async def asyncSetUp(self):
        # Point the gate at a port where nothing listens.
        dead = FakeAmi()
        await dead.start()
        port = dead.port
        await dead.stop()
        self.config_text = default_config(port)
        await super().asyncSetUp()

    async def test_unreachable_asterisk_fails_the_client_login(self):
        client = await self.client()
        reply = await client.login()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertEqual(header(reply, "actionid"), "login-1")
        self.assertTrue(await client.closed())
        out = await self.stop_gate()
        self.assertIn("login failed", out)
        self.assertNotIn(UPSTREAM_SECRET, out)


class PassThroughTests(GateTestCase):
    async def test_rpt_status_reaches_asterisk_and_the_reply_comes_back_unchanged(self):
        client, upstream = await self.logged_in()
        client.send_raw(b"ACTION: RptStatus\r\nCOMMAND: XStat\r\nNODE: 1999\r\nActionID: s1\r\n\r\n")
        reply = await client.read()
        self.assertEqual(reply.encode(), FakeAmi.RPT_STATUS_BODY + b"ActionID: s1\r\n\r\n")
        self.assertEqual(upstream.messages()[1], "ACTION: RptStatus\r\nCOMMAND: XStat\r\nNODE: 1999\r\nActionID: s1")

    async def test_every_poll_passes_for_a_read_login(self):
        client, upstream = await self.logged_in()
        for action in ("Ping", "Events", "RptLocalNodes", "RptStatus"):
            with self.subTest(action=action):
                reply = await client.request(("Action", action), ("ActionID", action))
                self.assertEqual(header(reply, "response"), "Success", reply)
                self.assertEqual(header(reply, "actionid"), action)
        self.assertEqual(upstream.actions(), ["Login", "Ping", "Events", "RptLocalNodes", "RptStatus"])

    async def test_header_names_and_action_names_are_case_insensitive(self):
        client, upstream = await self.logged_in()
        reply = await client.request(("aCtIoN", "pInG"), ("actionid", "c1"))
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual(upstream.actions()[-1], "pInG")

    async def test_logoff_is_forwarded_and_the_session_closes(self):
        client, upstream = await self.logged_in()
        client.send_raw(b"ACTION: Logoff\r\n\r\n")
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Goodbye")
        self.assertTrue(await client.closed())
        self.assertEqual(upstream.actions()[-1], "Logoff")

    async def test_events_from_asterisk_reach_the_client_unchanged(self):
        client, upstream = await self.logged_in()
        event = b"Event: FullyBooted\r\nPrivilege: system,all\r\nStatus: Fully Booted\r\n\r\n"
        upstream.send(event)
        self.assertEqual((await client.read()).encode(), event)

    async def test_client_disconnect_closes_the_upstream_session(self):
        client, upstream = await self.logged_in()
        await client.close()
        await asyncio.wait_for(upstream.closed.wait(), TIMEOUT)

    async def test_asterisk_disconnect_closes_the_client(self):
        client, upstream = await self.logged_in()
        upstream.writer.close()
        self.assertTrue(await client.closed())

    async def test_lf_only_line_endings_are_accepted(self):
        client, upstream = await self.logged_in()
        client.send_raw(b"Action: Ping\nActionID: lf\n\n")
        reply = await client.read()
        self.assertEqual(header(reply, "actionid"), "lf")
        self.assertEqual(upstream.messages()[-1], "Action: Ping\r\nActionID: lf")


class RefusalTests(GateTestCase):
    async def assert_refused(self, raw: bytes, action_id: str | None = "r1") -> str:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        client.send_raw(raw)
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error", reply)
        self.assertTrue(header(reply, "message"), reply)
        self.assertEqual(header(reply, "actionid"), action_id)
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])
        return reply

    async def test_command_is_refused_even_for_a_write_login(self):
        for command in ("core restart now", "rpt restart", "database put a b c", "rpt cmd 1999 ilink 3 1998"):
            with self.subTest(command=command):
                await self.assert_refused(build(("Action", "Command"), ("Command", command), ("ActionID", "r1")))

    async def test_unknown_action_is_refused(self):
        await self.assert_refused(build(("Action", "Originate"), ("Channel", "Local/1@x"), ("ActionID", "r1")))

    async def test_message_without_an_action_is_refused(self):
        await self.assert_refused(build(("Command", "core restart now"), ("ActionID", "r1")))

    async def test_refused_without_action_id_has_none(self):
        reply = await self.assert_refused(build(("Action", "Originate")), action_id=None)
        self.assertNotIn("ActionID", reply)


class HardeningTests(GateTestCase):
    async def assert_refused(self, raw: bytes, action_id: str | None = "h1") -> None:
        client, upstream = await self.logged_in()
        client.send_raw(raw)
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error", reply)
        if action_id:
            self.assertEqual(header(reply, "actionid"), action_id)
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])

    async def test_cr_inside_a_header_value_is_refused(self):
        await self.assert_refused(b"Action: Ping\r\nActionID: h1\r\nX: a\rAction: Command\r\n\r\n")

    async def test_line_without_a_colon_is_refused(self):
        await self.assert_refused(b"Action: RptStatus\r\nActionID: h1\r\nNODE: 1999\ncore restart now\r\n\r\n")

    async def test_duplicate_action_headers_are_refused(self):
        await self.assert_refused(b"Action: Ping\r\nActionID: h1\r\naction: Command\r\nCommand: core restart now\r\n\r\n")

    async def test_duplicate_command_headers_are_refused(self):
        await self.assert_refused(b"Action: RptStatus\r\nActionID: h1\r\nCommand: XStat\r\nCOMMAND: SawStat\r\nNODE: 1999\r\n\r\n")

    async def test_control_characters_are_refused(self):
        await self.assert_refused(b"Action: Ping\r\nActionID: h1\r\nX: a\x00b\r\n\r\n")

    async def test_invalid_utf8_is_refused(self):
        await self.assert_refused(b"Action: Ping\r\nActionID: h1\r\nX: \xff\xfe\r\n\r\n")

    async def test_smuggled_second_message_is_judged_on_its_own(self):
        client, upstream = await self.logged_in()
        client.send_raw(b"Action: Ping\r\nActionID: a\r\n\r\nAction: Command\r\nCommand: core restart now\r\nActionID: b\r\n\r\n")
        replies = {header(r, "actionid"): r for r in [await client.read(), await client.read()]}
        self.assertEqual(header(replies["a"], "response"), "Success")
        self.assertEqual(header(replies["b"], "response"), "Error")
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping", "Ping"])

    async def test_overlong_line_is_refused_and_closed(self):
        client, upstream = await self.logged_in()
        client.send_raw(b"Action: Ping\r\nX: " + b"a" * 2000 + b"\r\n\r\n")
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertTrue(await client.closed())
        self.assertEqual(upstream.actions(), ["Login"])

    async def test_oversize_message_is_refused_and_closed(self):
        client, upstream = await self.logged_in()
        client.send_raw(b"Action: Ping\r\n" + b"X: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\r\n" * 400)
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertTrue(await client.closed())
        self.assertEqual(upstream.actions(), ["Login"])

    async def test_oversize_before_login_is_refused_and_closed(self):
        client = await self.client()
        client.send_raw(b"Action: Login\r\n" + b"X: " + b"a" * 20000)
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error")
        self.assertTrue(await client.closed())
        self.assertEqual(self.fake.connections, [])


class LoggingTests(GateTestCase):
    async def test_login_success_is_logged_with_name_and_source(self):
        await self.logged_in()
        out = await self.stop_gate()
        line = next(l for l in out.splitlines() if "login" in l and "viewer" in l)
        self.assertIn("127.0.0.1", line)
        self.assertIn("accepted", line)

    async def test_login_failures_are_logged_with_the_reason(self):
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
    async def test_wrong_source_is_logged_as_such(self):
        client = await self.client(source="127.0.0.2")
        await client.login("viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assertTrue(any("127.0.0.2" in l and "source not permitted" in l for l in out.splitlines()), out)

    async def test_client_text_cannot_forge_log_fields(self):
        client = await self.client()
        await client.login("viewer source=192.0.2.9 reason=ok", "x")
        client = await self.client()
        await client.login()
        await client.request(("Action", "Command"), ("Command", 'x" reason="allowed'), ("ActionID", "f"))
        out = await self.stop_gate()
        # The forged fields stay inside the quoted value; the real ones follow it.
        self.assertIn('login="viewer source=192.0.2.9 reason=ok" source=127.0.0.1 ', out)
        self.assertIn('command="x\\" reason=\\"allowed" reason=', out)

    async def test_refused_actions_are_logged(self):
        client, upstream = await self.logged_in()
        await client.request(("Action", "Command"), ("Command", "core restart now"), ("ActionID", "x"))
        out = await self.stop_gate()
        line = next(l for l in out.splitlines() if "core restart now" in l)
        self.assertIn("refused", line)
        self.assertIn("viewer", line)
        self.assertIn("127.0.0.1", line)

    async def test_polls_are_not_logged(self):
        client, upstream = await self.logged_in()
        for action in ("Ping", "RptStatus", "RptLocalNodes", "Events"):
            await client.request(("Action", action), ("ActionID", "q"))
        out = await self.stop_gate()
        for action in ("Ping", "RptStatus", "RptLocalNodes", "Events"):
            self.assertNotIn(action, out)

    async def test_secrets_never_appear_in_output(self):
        await self.logged_in()
        client = await self.client()
        await client.login("viewer", "client-Supplied-wrong-S3cret")
        out = await self.stop_gate()
        for secret in (UPSTREAM_SECRET, VIEWER_SECRET, "client-Supplied-wrong-S3cret"):
            self.assertNotIn(secret, out)

    async def test_log_injection_through_a_login_name_is_refused(self):
        client = await self.client()
        client.send_raw(b"Action: Login\r\nUsername: evil\rlogin viewer accepted\r\nSecret: x\r\n\r\n")
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error")
        out = await self.stop_gate()
        self.assertNotIn("accepted", out)
        self.assertNotIn("\r", out)


class ConfigTests(unittest.IsolatedAsyncioTestCase):
    BASE = textwrap.dedent("""\
        [general]
        listen = 127.0.0.1
        port = 0
        upstream_host = 127.0.0.1
        upstream_port = 5038
        upstream_username = gateupstream
        upstream_secret = {secret}

        [login:viewer]
        secret = viewer-S3cret
        permit = 127.0.0.1
        mode = read
        """)

    async def assert_bad(self, text: str, *expect: str) -> str:
        code, out = await run_gate_to_exit(text)
        self.assertNotEqual(code, 0, out)
        for piece in expect:
            self.assertIn(piece, out)
        return out

    async def test_missing_upstream_secret_exits_non_zero(self):
        text = self.BASE.format(secret="x").replace("upstream_secret = x\n", "")
        await self.assert_bad(text, "upstream_secret")

    async def test_login_without_a_secret_exits_non_zero(self):
        await self.assert_bad(self.BASE.format(secret="x").replace("secret = viewer-S3cret\n", ""), "login:viewer")

    async def test_bad_permit_address_exits_non_zero(self):
        await self.assert_bad(self.BASE.format(secret="x").replace("permit = 127.0.0.1", "permit = 192.0.2.300"), "permit")

    async def test_bad_mode_exits_non_zero(self):
        await self.assert_bad(self.BASE.format(secret="x").replace("mode = read", "mode = admin"), "mode")

    async def test_unknown_section_exits_non_zero(self):
        await self.assert_bad(self.BASE.format(secret="x") + "\n[conect]\nenabled = yes\n", "conect")

    async def test_unknown_setting_exits_non_zero(self):
        await self.assert_bad(self.BASE.format(secret="x").replace("mode = read", "mode = read\nmdoe = write"), "mdoe")

    async def test_no_logins_exits_non_zero(self):
        text = self.BASE.format(secret="x").split("[login:viewer]")[0]
        await self.assert_bad(text, "login")

    async def test_empty_config_exits_non_zero(self):
        code, out = await run_gate_to_exit("")
        self.assertNotEqual(code, 0, out)

    async def test_percent_in_a_secret_is_fine(self):
        fake = FakeAmi()
        await fake.start()
        try:
            from tests.harness import Gate
            gate = Gate(default_config(fake.port))
            await gate.start()
            await gate.stop()
        finally:
            await fake.stop()

    async def test_malformed_lines_never_echo_a_secret(self):
        text = self.BASE.format(secret="upstream-Hidden-S3cret").replace(
            "upstream_secret", "upstream_secret upstream-Hidden-S3cret\nbroken line upstream-Hidden-S3cret\nupstream_secret"
        )
        out = await self.assert_bad(text)
        self.assertNotIn("Hidden-S3cret", out)

    async def test_duplicate_setting_never_echoes_a_secret(self):
        text = self.BASE.format(secret="upstream-Hidden-S3cret") + "\n"
        text = text.replace("upstream_secret = upstream-Hidden-S3cret\n",
                            "upstream_secret = upstream-Hidden-S3cret\nupstream_secret = upstream-Hidden-S3cret\n")
        out = await self.assert_bad(text)
        self.assertNotIn("Hidden-S3cret", out)


if __name__ == "__main__":
    unittest.main()
