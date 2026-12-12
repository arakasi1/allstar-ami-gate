"""Reloading the config on SIGHUP, as `systemctl reload` does: permitted sessions carry on, revoked ones end."""

from __future__ import annotations

import asyncio

from tests.harness import (
    TIMEOUT,
    UPSTREAM_SECRET,
    VIEWER_SECRET,
    WRITER_SECRET,
    AmiClient,
    FakeConnection,
    GateTestCase,
    header,
    second_loopback_works,
)
from tests.test_link_commands import link_config

CONNECT = "rpt cmd 1999 ilink 3 1998"


class ReloadTestCase(GateTestCase):
    """A gate with connect on, and helpers for one client that stays connected across reloads."""

    def make_config(self, upstream_port: int) -> str:
        return link_config(upstream_port, ("connect",))

    def config(self, enabled: tuple[str, ...] = ("connect",)) -> str:
        """The gate's config with the sections in `enabled` turned on."""
        return link_config(self.fake.port, enabled)

    async def send_command(self, client: AmiClient, upstream: FakeConnection, text: str = CONNECT) -> str:
        """Send one Command on an open session and return the reply, once the fake has caught up."""
        reply = await client.request(("Action", "Command"), ("Command", text), ("ActionID", "c1"))
        await self.sync(client, upstream)
        return reply

    def assert_forwarded(self, reply: str, upstream: FakeConnection, text: str = CONNECT) -> None:
        """`text` reached Asterisk on this session and Asterisk's reply came back."""
        self.assertEqual(header(reply, "output"), "fake ran it", reply)
        self.assertIn(f"Action: Command\r\nCommand: {text}\r\nActionID: c1", upstream.messages())

    def assert_not_forwarded(self, reply: str, upstream: FakeConnection, text: str = CONNECT) -> None:
        """`text` was refused with the ActionID echoed and never reached Asterisk on this session."""
        self.assertEqual(header(reply, "response"), "Error", reply)
        self.assertEqual(header(reply, "actionid"), "c1", reply)
        self.assertNotIn(f"Command: {text}", "".join(upstream.messages()))

    async def assert_session_ended(self, client: AmiClient, upstream: FakeConnection) -> None:
        """The reload itself closed the session and its upstream, with no action from the client."""
        before = len(upstream.messages())
        self.assertTrue(await client.closed())
        await asyncio.wait_for(upstream.closed.wait(), TIMEOUT)
        self.assertEqual(len(upstream.messages()), before)


class SectionChangeTests(ReloadTestCase):
    async def test_a_section_turned_off_is_refused_on_the_same_session(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        self.assert_forwarded(await self.send_command(client, upstream), upstream)
        upstream.received.clear()

        await self.gate.reload(self.config(enabled=()))

        reply = await self.send_command(client, upstream)
        self.assert_not_forwarded(reply, upstream)
        self.assertIn("connect is not enabled", header(reply, "message") or "")

    async def test_a_section_turned_on_is_allowed_on_the_same_session(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        monitor = "rpt cmd 1999 ilink 2 1998"
        self.assert_not_forwarded(await self.send_command(client, upstream, monitor), upstream, monitor)

        await self.gate.reload(self.config(enabled=("connect", "monitor")))

        self.assert_forwarded(await self.send_command(client, upstream, monitor), upstream, monitor)

    async def test_the_reload_is_logged(self) -> None:
        line = await self.gate.reload(self.config(enabled=()))
        self.assertIn("INFO", line)
        self.assertIn(str(self.gate.config_path), line)

    async def test_the_session_and_its_upstream_survive_the_reload(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        await self.gate.reload(self.config(enabled=()))
        await self.sync(client, upstream)
        self.assertEqual(len(self.fake.connections), 1)
        self.assertFalse(upstream.closed.is_set())


class LoginChangeTests(ReloadTestCase):
    async def test_a_login_turned_read_only_is_refused_commands_on_the_same_session(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        await self.gate.reload(self.config().replace("mode = write", "mode = read"))
        reply = await self.send_command(client, upstream)
        self.assert_not_forwarded(reply, upstream)
        self.assertIn("read-only", header(reply, "message") or "")

    async def test_a_login_turned_writable_may_command_on_the_same_session(self) -> None:
        client, upstream = await self.logged_in()
        await self.gate.reload(self.config().replace("mode = read", "mode = write"))
        self.assert_forwarded(await self.send_command(client, upstream), upstream)

    async def test_a_removed_login_ends_its_open_session_and_cannot_log_in_again(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        text = self.config()
        text = text[: text.index("[login:writer]")] + text[text.index("\n[connect]") :]
        await self.gate.reload(text)

        await self.assert_session_ended(client, upstream)
        again = await self.client()
        self.assertEqual(header(await again.login("writer", WRITER_SECRET), "response"), "Error")
        out = await self.stop_gate()
        self.assertIn('closed: login="writer" source=127.0.0.1 reason="login removed on reload"', out)

    async def test_a_changed_secret_ends_open_sessions_and_only_the_new_one_logs_in(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        await self.gate.reload(self.config().replace(WRITER_SECRET, "rotated-S3cret"))

        await self.assert_session_ended(client, upstream)
        old = await self.client()
        self.assertEqual(header(await old.login("writer", WRITER_SECRET), "response"), "Error")
        await self.logged_in("writer", "rotated-S3cret")
        out = await self.stop_gate()
        self.assertIn('reason="secret changed on reload"', out)
        self.assertNotIn("rotated-S3cret", out)

    async def test_a_narrowed_permit_ends_sessions_from_sources_it_no_longer_covers(self) -> None:
        if not second_loopback_works():
            self.skipTest("needs 127.0.0.2")
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        await self.gate.reload(self.config().replace("permit = 127.0.0.0/8", "permit = 127.0.0.2"))
        await self.assert_session_ended(client, upstream)
        out = await self.stop_gate()
        self.assertIn('reason="source not permitted after reload"', out)

    async def test_a_session_that_only_listens_for_events_is_cut_off_by_the_reload(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        upstream.send(b"Event: RPT_LINKS\r\nNode: 1999\r\n\r\n")
        self.assertEqual(header(await client.read(), "event"), "RPT_LINKS")

        await self.gate.reload(self.config().replace(WRITER_SECRET, "rotated-S3cret"))

        await self.assert_session_ended(client, upstream)

    async def test_a_login_revoked_while_asterisk_answers_is_refused(self) -> None:
        self.fake.login_released.clear()
        client = await self.client()
        client.send(("Action", "Login"), ("Username", "writer"), ("Secret", WRITER_SECRET), ("ActionID", "login-1"))
        upstream = await self.fake.wait_connection(0)
        await self.gate.reload(self.config().replace(WRITER_SECRET, "rotated-S3cret"))
        self.fake.login_released.set()

        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error", reply)
        self.assertEqual(header(reply, "actionid"), "login-1", reply)
        self.assertTrue(await client.closed())
        await asyncio.wait_for(upstream.closed.wait(), TIMEOUT)
        out = await self.stop_gate()
        self.assertIn('login refused: login="writer" source=127.0.0.1 reason="secret changed on reload"', out)
        self.assertNotIn("login accepted", out)

    async def test_an_unchanged_login_keeps_its_session_while_another_is_cut_off(self) -> None:
        viewer, viewer_upstream = await self.logged_in()
        writer, writer_upstream = await self.logged_in("writer", WRITER_SECRET)
        # Only the writer's block changes; the viewer's session must carry on.
        await self.gate.reload(self.config().replace(WRITER_SECRET, "rotated-S3cret"))

        await self.assert_session_ended(writer, writer_upstream)
        await self.sync(viewer, viewer_upstream)
        self.assertFalse(viewer_upstream.closed.is_set())
        self.assertEqual(len(self.fake.connections), 2)


class BadReloadTests(ReloadTestCase):
    BAD = "[general]\nlisten = 127.0.0.1\n"

    async def test_a_bad_file_keeps_the_old_rules_on_the_open_session(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        line = await self.gate.reload(self.BAD)
        self.assertIn("ERROR", line)
        self.assertIn("keeping the old config", line)
        self.assertIn("[general] upstream_username is missing", line)
        self.assert_forwarded(await self.send_command(client, upstream), upstream)

    async def test_a_bad_file_keeps_the_old_logins(self) -> None:
        await self.gate.reload(self.BAD)
        await self.logged_in("writer", WRITER_SECRET)

    async def test_a_bad_file_that_would_tighten_the_rules_changes_nothing(self) -> None:
        # Connect off, but a login with a bad mode: the whole file is refused, connect stays on.
        bad = self.config(enabled=()).replace("mode = read", "mode = sideways")
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        line = await self.gate.reload(bad)
        self.assertIn("mode must be read or write", line)
        self.assert_forwarded(await self.send_command(client, upstream), upstream)

    async def test_a_later_good_reload_still_works(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        await self.gate.reload(self.BAD)
        line = await self.gate.reload(self.config(enabled=()))
        self.assertIn("reloaded", line)
        self.assert_not_forwarded(await self.send_command(client, upstream), upstream)

    async def test_a_missing_file_keeps_the_old_rules(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        self.gate.config_path.unlink()
        line = await self.gate.signal_reload()
        self.assertIn("cannot read", line)
        self.assert_forwarded(await self.send_command(client, upstream), upstream)

    async def test_no_secret_appears_in_the_output(self) -> None:
        bad = self.config().replace("mode = read", "mode = sideways")
        await self.gate.reload(bad)
        await self.gate.reload(self.config(enabled=()))
        out = await self.stop_gate()
        for secret in (UPSTREAM_SECRET, VIEWER_SECRET, WRITER_SECRET):
            self.assertNotIn(secret, out)

    async def test_a_placeholder_secret_keeps_the_old_config(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        placeholder = self.config(enabled=()).replace(f"secret = {WRITER_SECRET}", "secret = CHANGE-ME-writer-secret")
        line = await self.gate.reload(placeholder)
        self.assertIn("reload failed", line)
        self.assertIn("[login:writer] secret is still the example's placeholder", line)
        self.assert_forwarded(await self.send_command(client, upstream), upstream)
        await self.logged_in("writer", WRITER_SECRET)
        self.assertNotIn("CHANGE-ME", await self.stop_gate())


class ListenAndUpstreamReloadTests(ReloadTestCase):
    async def test_a_changed_port_needs_a_restart_but_the_rest_applies(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        text = self.config(enabled=()).replace("port = 0", "port = 1", 1)
        await self.gate.reload(text)

        self.assert_not_forwarded(await self.send_command(client, upstream), upstream)
        await self.logged_in()  # still listening where it was
        out = await self.stop_gate()
        self.assertIn("listen and port changes need a restart", out)

    async def test_an_unchanged_listen_and_port_do_not_warn(self) -> None:
        await self.gate.reload(self.config(enabled=()))
        out = await self.stop_gate()
        self.assertNotIn("need a restart", out)

    async def test_changed_upstream_settings_apply_to_new_sessions_only(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        await self.gate.reload(self.config().replace(UPSTREAM_SECRET, "another-upstream-S3cret"))

        self.assert_forwarded(await self.send_command(client, upstream), upstream)
        newcomer = await self.client()
        reply = await newcomer.login()
        self.assertEqual(header(reply, "message"), "Asterisk is not available", reply)
        out = await self.stop_gate()
        self.assertNotIn("another-upstream-S3cret", out)


class AnyTargetReloadTests(ReloadTestCase):
    async def test_an_exclude_added_on_reload_applies_to_the_open_session(self) -> None:
        await self.gate.reload(link_config(self.fake.port, ("connect",), targets="any"))
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        self.assert_forwarded(await self.send_command(client, upstream), upstream)
        upstream.received.clear()

        await self.gate.reload(link_config(self.fake.port, ("connect",), targets="any", exclude="club"))

        reply = await self.send_command(client, upstream)
        self.assert_not_forwarded(reply, upstream)
        self.assertIn("1998 is excluded from connect targets", header(reply, "message") or "")
