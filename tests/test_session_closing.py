"""Ending sessions at once: a revoked session on reload, and every session on SIGTERM.

A dashboard that has stopped reading must not hold either up, and must not be
handed anything the gate had already queued for it.
"""

from __future__ import annotations

import asyncio
import signal
import time

from tests.harness import (
    TIMEOUT,
    WRITER_SECRET,
    FakeConnection,
    FakeSystem,
    GateTestCase,
    StalledDashboard,
    default_config,
)
from tests.test_node_stats import stats_config

# About 1 KB, so a few thousand fill every buffer between the fake and a stalled dashboard.
EVENT = b"Event: RPT_RXKEYED\r\nNode: 1999\r\nPad: " + b"x" * 990 + b"\r\n\r\n"
# Far below what the gate queues for a stalled dashboard, but above what its own small
# receive buffer already holds, which no reset can take back.
DELIVERED_AT_MOST = 32 * 1024


class SessionClosingTestCase(GateTestCase):
    """A gate run through the test launcher, which shows ResourceWarnings, with helpers for a stalled dashboard."""

    def make_system(self) -> FakeSystem:
        return FakeSystem()

    async def stalled(self, user: str = "writer", secret: str = WRITER_SECRET) -> tuple[StalledDashboard, FakeConnection]:
        """A dashboard that has stopped reading, with every buffer between it and the fake full."""
        index = len(self.fake.connections)
        dashboard = await StalledDashboard.connect(self.gate.port, user, secret)
        self.addCleanup(dashboard.close)
        self.assertIn(b"Response: Success", dashboard.reply)
        upstream = await self.fake.wait_connection(index)
        await upstream.flood(EVENT)
        return dashboard, upstream

    def assert_quiet(self, out: str) -> None:
        """Nothing in the output shows a session closed carelessly."""
        for noise in ("Traceback", "ResourceWarning", "socket.send() raised exception", "Exception in callback"):
            self.assertNotIn(noise, out)


class RevocationTests(SessionClosingTestCase):
    async def test_a_revoked_dashboard_that_stopped_reading_is_reset_and_its_upstream_closed(self) -> None:
        viewer, viewer_upstream = await self.logged_in()
        dashboard, upstream = await self.stalled()

        started = time.monotonic()
        await self.gate.reload(default_config(self.fake.port).replace(WRITER_SECRET, "rotated-S3cret"))

        await asyncio.wait_for(upstream.closed.wait(), 1.0)
        self.assertLess(time.monotonic() - started, 1.0)
        delivered, ending = await dashboard.read_rest()
        self.assertEqual(ending, "reset", f"after {delivered} bytes")
        self.assertLess(delivered, DELIVERED_AT_MOST)
        # The viewer's login didn't change, so its session carries on.
        await self.sync(viewer, viewer_upstream)
        self.assertFalse(viewer_upstream.closed.is_set())
        out = await self.stop_gate()
        self.assertEqual(out.count("closed:"), 1, out)
        self.assertIn('closed: login="writer" source=127.0.0.1 reason="secret changed on reload"', out)
        self.assert_quiet(out)


class ShutdownTests(SessionClosingTestCase):
    async def test_sigterm_with_a_stalled_dashboard_stops_within_two_seconds(self) -> None:
        await self.stalled()
        process = self.gate.process
        assert process is not None
        started = time.monotonic()
        process.send_signal(signal.SIGTERM)
        try:
            await asyncio.wait_for(process.wait(), 2.0)
        finally:
            # A gate that hangs must not outlive the test.
            if process.returncode is None:
                process.kill()
                await process.wait()
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(process.returncode, 0)
        out = await self.stop_gate()
        self.assertIn("INFO: stopped", out)
        self.assert_quiet(out)


class ReloadOrderTests(SessionClosingTestCase):
    """Stats start off, so a reload that turns them on has to start them."""

    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port, enabled="no")

    async def test_a_session_is_revoked_even_when_node_stats_then_fail_to_start(self) -> None:
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        assert self.system is not None
        self.system.fail_stats_start()
        text = stats_config(self.fake.port, enabled="yes")
        text = text[: text.index("[login:writer]")] + text[text.index("\n[node_stats]") :]

        line = await self.gate.reload(text)

        self.assertIn("reloaded", line)
        self.assertTrue(await client.closed())
        await asyncio.wait_for(upstream.closed.wait(), TIMEOUT)
        out = await self.stop_gate()
        self.assertIn('closed: login="writer" source=127.0.0.1 reason="login removed on reload"', out)
        self.assertIn("ERROR: node stats: cannot start: RuntimeError: node stats made to fail by the test", out)
        # Rechecked first, so a failure there could never have skipped the revocation.
        self.assertLess(out.index("closed:"), out.index("node stats: cannot start"))
        # Logged as one line, not as a traceback from the signal handler.
        self.assert_quiet(out)
