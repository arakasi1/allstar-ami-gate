"""Limiting connections: a source no permit covers is closed before the greeting, at most 5
connections from one source and 50 in all may wait to log in, and refused connections are
summarised in the log."""

from __future__ import annotations

import asyncio
import os
import signal
import time
import unittest

from tests.harness import (
    TIMEOUT,
    VIEWER_SECRET,
    WRITER_SECRET,
    AmiClient,
    FakeSystem,
    GateTestCase,
    default_config,
    header,
    second_loopback_works,
)

# Asterisk's own authlimit default.
MAX_WAITING = 50
MAX_PER_SOURCE = 5
PER_SOURCE_REASON = "too many connections from this source waiting to log in"
SUMMARY = "connections refused in the last"


def narrow_config(upstream_port: int) -> str:
    """The default config with the writer's permit narrowed, so no login permits 127.0.0.2."""
    return default_config(upstream_port).replace("permit = 127.0.0.0/8", "permit = 127.0.0.1")


class ConnectionLimitTestCase(GateTestCase):
    """A gate run through the test launcher, so a refusal summary comes after a second, not a minute."""

    def make_system(self) -> FakeSystem:
        return FakeSystem()

    async def raw(self, source: str | None = None) -> asyncio.StreamReader:
        """Connect without reading the greeting; the connection is closed at teardown."""
        local = (source, 0) if source else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", self.gate.port, local_addr=local), TIMEOUT
        )
        self.addCleanup(writer.close)
        return reader

    async def first_bytes(self, reader: asyncio.StreamReader) -> bytes:
        """What the gate sends first: b"" if it closes without a word."""
        try:
            return await asyncio.wait_for(reader.read(100), TIMEOUT)
        except ConnectionResetError:
            return b"<reset>"

    def assert_quiet(self, out: str) -> None:
        """No tracebacks or unclosed sockets in the output."""
        for noise in ("Traceback", "ResourceWarning", "out of system resource", "Exception in callback"):
            self.assertNotIn(noise, out)


@unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
class SourceCheckTests(ConnectionLimitTestCase):
    def make_config(self, upstream_port: int) -> str:
        return narrow_config(upstream_port)

    async def test_a_source_no_permit_covers_gets_eof_with_no_greeting(self) -> None:
        reader = await self.raw("127.0.0.2")
        self.assertEqual(await self.first_bytes(reader), b"")
        self.assertEqual(self.fake.connections, [])
        out = await self.gate.wait_output("connection refused:")
        self.assertIn('WARNING: connection refused: source=127.0.0.2 reason="source not permitted"', out)
        # A permitted source is greeted as before.
        await self.logged_in()
        self.assert_quiet(await self.stop_gate())

    async def test_the_first_refusal_from_each_source_is_logged_at_once_then_one_summary_follows(self) -> None:
        # Linux routes all of 127.0.0.0/8 to lo, so 127.0.0.3 is a third source.
        for source in ("127.0.0.2", "127.0.0.2", "127.0.0.3", "127.0.0.2"):
            self.assertEqual(await self.first_bytes(await self.raw(source)), b"")
        out = await self.gate.wait_output(SUMMARY)
        lines = [line for line in out.splitlines() if "connection refused:" in line]
        self.assertEqual(
            lines,
            [
                'WARNING: connection refused: source=127.0.0.2 reason="source not permitted"',
                'WARNING: connection refused: source=127.0.0.3 reason="source not permitted"',
            ],
        )
        summary = next(line for line in out.splitlines() if SUMMARY in line)
        self.assertEqual(
            summary,
            'WARNING: connections refused in the last 1 s: count=4 reasons="source not permitted: 4"'
            ' sources="127.0.0.2: 3, 127.0.0.3: 1"',
        )
        # A new period: the next refusal from 127.0.0.2 is logged at once again.
        await self.raw("127.0.0.2")
        out = await self.gate.wait_output("connection refused: source=127.0.0.2", count=2)
        self.assertLess(out.index(summary), out.rindex("connection refused: source=127.0.0.2"))

    async def test_the_summary_names_the_five_sources_refused_most_and_counts_the_rest(self) -> None:
        sources = [f"127.0.0.{n}" for n in range(2, 9)]
        # 127.0.0.8 most, then 127.0.0.7; the rest once each, so first seen comes first.
        for source in sources + ["127.0.0.8", "127.0.0.8", "127.0.0.7"]:
            self.assertEqual(await self.first_bytes(await self.raw(source)), b"")
        out = await self.gate.wait_output(SUMMARY)
        summary = next(line for line in out.splitlines() if SUMMARY in line)
        self.assertTrue(
            summary.endswith(
                ' count=10 reasons="source not permitted: 10"'
                ' sources="127.0.0.8: 3, 127.0.0.7: 2, 127.0.0.2: 1, 127.0.0.3: 1, 127.0.0.4: 1 and 2 more"'
            ),
            summary,
        )
        self.assertEqual(out.count("connection refused:"), 7, out)

    async def test_sigterm_with_connections_waiting_and_a_summary_due_stops_promptly(self) -> None:
        waiting = [await self.client() for _ in range(5)]
        self.assertTrue(all(client.banner for client in waiting))
        await self.raw("127.0.0.2")
        await self.gate.wait_output("connection refused:")
        process = self.gate.process
        assert process is not None
        started = time.monotonic()
        process.send_signal(signal.SIGTERM)
        try:
            await asyncio.wait_for(process.wait(), 2.0)
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        self.assertLess(time.monotonic() - started, 2.0)
        self.assertEqual(process.returncode, 0)
        out = await self.stop_gate()
        # The period's counts are not lost: the summary comes out before the gate stops.
        self.assertLess(out.index(SUMMARY), out.index("INFO: stopped"))
        self.assert_quiet(out)


@unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
class WaitingLimitTests(ConnectionLimitTestCase):
    async def test_with_50_waiting_from_10_sources_a_51st_gets_eof_and_a_dashboard_that_logs_in_still_works(
        self,
    ) -> None:
        # Linux routes all of 127.0.0.0/8 to lo; the writer's 127.0.0.0/8 permits every one of them.
        # Each has its greeting, so the gate has counted it.
        waiting = [
            await self.client(source=f"127.0.0.{n}")
            for n in range(1, MAX_WAITING // MAX_PER_SOURCE + 1)
            for _ in range(MAX_PER_SOURCE)
        ]
        self.assertEqual(len(waiting), MAX_WAITING)
        self.assertTrue(all(client.banner.startswith("Asterisk Call Manager/") for client in waiting))
        self.assertEqual(await self.first_bytes(await self.raw("127.0.0.11")), b"")

        # waiting[0] is from 127.0.0.1, which the viewer permits.
        reply = await waiting[0].login()
        self.assertEqual(header(reply, "response"), "Success", reply)
        upstream = await self.fake.wait_connection(0)
        await self.sync(waiting[0], upstream)
        # Logged in, it no longer waits, so there is room for one more.
        newcomer = await self.client(source="127.0.0.11")
        self.assertTrue(newcomer.banner.startswith("Asterisk Call Manager/"), newcomer.banner)

        out = await self.gate.wait_output(SUMMARY)
        self.assertIn(
            'WARNING: connection refused: source=127.0.0.11 reason="too many connections waiting to log in"', out
        )
        self.assertIn(
            'count=1 reasons="too many connections waiting to log in: 1" sources="127.0.0.11: 1"', out
        )
        self.assert_quiet(await self.stop_gate())


@unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
class PerSourceLimitTests(ConnectionLimitTestCase):
    """127.0.0.2 is permitted (the writer's 127.0.0.0/8), so its connections are greeted and wait."""

    async def waiting_from(self, source: str) -> list[AmiClient]:
        """MAX_PER_SOURCE greeted connections from `source`, none logged in."""
        waiting = [await self.client(source=source) for _ in range(MAX_PER_SOURCE)]
        self.assertTrue(all(client.banner.startswith("Asterisk Call Manager/") for client in waiting))
        return waiting

    async def test_with_5_waiting_from_a_source_a_6th_from_it_gets_eof_but_another_source_logs_in(self) -> None:
        await self.waiting_from("127.0.0.2")
        self.assertEqual(await self.first_bytes(await self.raw("127.0.0.2")), b"")
        await self.logged_in()

        out = await self.gate.wait_output(SUMMARY)
        self.assertIn(f'WARNING: connection refused: source=127.0.0.2 reason="{PER_SOURCE_REASON}"', out)
        self.assertIn(f'count=1 reasons="{PER_SOURCE_REASON}: 1" sources="127.0.0.2: 1"', out)
        self.assert_quiet(await self.stop_gate())

    async def test_once_one_of_the_5_logs_in_a_new_connection_from_that_source_is_greeted(self) -> None:
        waiting = await self.waiting_from("127.0.0.2")
        # Only the writer permits 127.0.0.2.
        reply = await waiting[0].login("writer", WRITER_SECRET)
        self.assertEqual(header(reply, "response"), "Success", reply)
        await self.sync(waiting[0], await self.fake.wait_connection(0))

        newcomer = await self.client(source="127.0.0.2")
        self.assertTrue(newcomer.banner.startswith("Asterisk Call Manager/"), newcomer.banner)
        self.assert_quiet(await self.stop_gate())

    async def test_once_one_of_the_5_closes_a_new_connection_from_that_source_is_greeted(self) -> None:
        waiting = await self.waiting_from("127.0.0.2")
        await waiting[0].close()
        # The gate notices the close in its own time, so try until it has.
        loop = asyncio.get_running_loop()
        deadline = loop.time() + TIMEOUT
        while not (greeting := await self.first_bytes(await self.raw("127.0.0.2"))) and loop.time() < deadline:
            await asyncio.sleep(0.05)
        self.assertTrue(greeting.startswith(b"Asterisk Call Manager/"), greeting)
        self.assert_quiet(await self.stop_gate())

    async def test_a_source_no_permit_covers_is_refused_as_such_even_with_5_waiting(self) -> None:
        await self.waiting_from("127.0.0.2")
        # Connections waiting to log in have no login to recheck, so the reload leaves them open.
        out = await self.gate.reload(narrow_config(self.fake.port))
        self.assertIn("INFO: reloaded:", out)

        self.assertEqual(await self.first_bytes(await self.raw("127.0.0.2")), b"")
        out = await self.gate.wait_output("connection refused:")
        self.assertIn('WARNING: connection refused: source=127.0.0.2 reason="source not permitted"', out)
        self.assertNotIn(PER_SOURCE_REASON, out)
        self.assert_quiet(await self.stop_gate())


@unittest.skipUnless(os.path.isdir("/proc/self/fd"), "needs /proc/self/fd to limit the gate's files")
class AcceptFailureTests(ConnectionLimitTestCase):
    """A gate allowed only a few more files once listening, so a handful of idle connections use them up."""

    def make_system(self) -> FakeSystem:
        system = FakeSystem()
        system.limit_files(3)
        return system

    async def test_running_out_of_file_descriptors_logs_no_tracebacks_and_the_gate_recovers(self) -> None:
        # Connect until one isn't greeted: the gate couldn't accept it, so it waits in the kernel's queue.
        writers = []
        for _ in range(20):
            reader, writer = await asyncio.open_connection("127.0.0.1", self.gate.port)
            self.addCleanup(writer.close)
            writers.append(writer)
            try:
                await asyncio.wait_for(reader.readline(), 0.5)
            except TimeoutError:
                break
        else:
            self.fail("the gate greeted every connection: its files were not limited")
        out = await self.gate.wait_output("accept failed")
        self.assertIn('WARNING: connection refused: source=- reason="accept failed (EMFILE)"', out)

        for writer in writers:
            writer.close()
        # asyncio tries accepting again a second later; by then the idle ones have gone.
        await self.logged_in()
        out = await self.gate.wait_output(SUMMARY)
        summary = next(line for line in out.splitlines() if SUMMARY in line)
        self.assertIn("accept failed (EMFILE): ", summary)
        self.assertNotIn("sources=", summary)
        self.assert_quiet(await self.stop_gate())


class PermittedSourceTests(ConnectionLimitTestCase):
    @unittest.skipUnless(second_loopback_works(), "needs 127.0.0.2 on loopback")
    async def test_a_wrong_secret_an_unknown_login_and_another_logins_source_get_identical_replies(self) -> None:
        # 127.0.0.2 is permitted (the writer's 127.0.0.0/8), so each is greeted and judged at Login.
        replies = []
        for user, secret in (("writer", "not-the-secret"), ("nobody", WRITER_SECRET), ("viewer", VIEWER_SECRET)):
            client = await self.client(source="127.0.0.2")
            replies.append(await client.login(user, secret))
            self.assertTrue(await client.closed())
        self.assertEqual(header(replies[0], "message"), "Authentication failed", replies[0])
        self.assertEqual(replies[1:], replies[:1] * 2)
        self.assertEqual(self.fake.connections, [])
