"""The test seam: a real gate process, a fake Asterisk AMI, and an AMI client.

Every test talks to the gate over TCP the way a dashboard would and checks
only two things: what the client got back, and what reached the fake AMI.
"""

from __future__ import annotations

import asyncio
import signal
import socket
import sys
import tempfile
import textwrap
import unittest
from dataclasses import dataclass, field
from pathlib import Path

GATE = Path(__file__).resolve().parent.parent / "allstar_ami_gate.py"
TIMEOUT = 5.0

UPSTREAM_USER = "gateupstream"
UPSTREAM_SECRET = "upstream-S3cret%value"
VIEWER_SECRET = "viewer-S3cret"
WRITER_SECRET = "writer-S3cret"


def split_headers(raw: str) -> list[tuple[str, str]]:
    """Split one AMI message into (name, value) pairs, names lower-cased."""
    pairs = []
    for line in raw.replace("\r\n", "\n").split("\n"):
        if not line:
            continue
        name, _, value = line.partition(":")
        pairs.append((name.strip().lower(), value.strip()))
    return pairs


def header(raw: str, name: str) -> str | None:
    """The first value of a header in one AMI message, or None."""
    for key, value in split_headers(raw):
        if key == name.lower():
            return value
    return None


def build(*pairs: tuple[str, str]) -> bytes:
    """An AMI message from header pairs, CRLF-terminated."""
    return ("".join(f"{k}: {v}\r\n" for k, v in pairs) + "\r\n").encode()


@dataclass
class FakeConnection:
    """One upstream session the gate opened to the fake AMI."""

    writer: asyncio.StreamWriter
    received: bytearray = field(default_factory=bytearray)
    closed: asyncio.Event = field(default_factory=asyncio.Event)

    def messages(self) -> list[str]:
        """Every complete message received so far, as text."""
        text = self.received.decode("utf-8", "replace")
        return text.split("\r\n\r\n")[:-1]

    def actions(self) -> list[str]:
        """The Action header of every message received so far."""
        return [header(m, "action") or "" for m in self.messages()]

    def send(self, data: bytes) -> None:
        """Push bytes (an event, say) to the gate."""
        self.writer.write(data)


class FakeAmi:
    """An in-process Asterisk AMI that records what it gets and answers from a script."""

    BANNER = b"Asterisk Call Manager/9.0.0\r\n"
    # Odd spacing and order on purpose: the gate must forward replies unchanged.
    RPT_STATUS_BODY = b"Response: Success\r\nNode: 1999\r\nConn: 1998   192.0.2.10  0  OUT  00:01:02  ESTABLISHED\r\n"

    def __init__(self) -> None:
        self.connections: list[FakeConnection] = []
        self.new_connection = asyncio.Event()
        self.accept_login = True
        # Clear to hold every Login reply until it is set again.
        self.login_released = asyncio.Event()
        self.login_released.set()
        self.server: asyncio.base_events.Server | None = None
        self.port = 0

    async def start(self) -> None:
        """Listen on a free loopback port."""
        self.server = await asyncio.start_server(self._handle, "127.0.0.1", 0)
        self.port = self.server.sockets[0].getsockname()[1]

    async def stop(self) -> None:
        """Close every session and stop listening."""
        for conn in self.connections:
            conn.writer.close()
        if self.server:
            self.server.close()
            await self.server.wait_closed()

    async def wait_connection(self, index: int) -> FakeConnection:
        """Wait until the gate has opened upstream session number `index`."""
        async def ready() -> FakeConnection:
            while len(self.connections) <= index:
                self.new_connection.clear()
                await self.new_connection.wait()
            return self.connections[index]
        return await asyncio.wait_for(ready(), TIMEOUT)

    def reply(self, raw: str) -> bytes:
        """The scripted reply to one message."""
        action = (header(raw, "action") or "").lower()
        aid = header(raw, "actionid")
        echo = f"ActionID: {aid}\r\n" if aid is not None else ""
        if action == "login":
            if self.accept_login and header(raw, "username") == UPSTREAM_USER and header(raw, "secret") == UPSTREAM_SECRET:
                return f"Response: Success\r\n{echo}Message: Authentication accepted\r\n\r\n".encode()
            return f"Response: Error\r\n{echo}Message: Authentication failed\r\n\r\n".encode()
        if action == "ping":
            return f"Response: Success\r\n{echo}Ping: Pong\r\nTimestamp: 1700000000.000000\r\n\r\n".encode()
        if action == "events":
            return f"Response: Success\r\n{echo}Events: Off\r\n\r\n".encode()
        if action == "rptstatus":
            return self.RPT_STATUS_BODY + echo.encode() + b"\r\n"
        if action == "rptlocalnodes":
            return f"Response: Success\r\n{echo}Node: 1999\r\nNode: 1998\r\n\r\n".encode()
        if action == "logoff":
            return f"Response: Goodbye\r\n{echo}Message: Thanks for all the fish.\r\n\r\n".encode()
        if action == "command":
            # Distinct from any gate refusal, so a test can tell a forwarded command by its reply.
            return f"Response: Success\r\n{echo}Message: Command output follows\r\nOutput: fake ran it\r\n\r\n".encode()
        return f"Response: Error\r\n{echo}Message: Invalid/unknown command\r\n\r\n".encode()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = FakeConnection(writer)
        self.connections.append(conn)
        self.new_connection.set()
        writer.write(self.BANNER)
        buffer = b""
        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                conn.received += chunk
                buffer += chunk
                while b"\r\n\r\n" in buffer:
                    raw, buffer = buffer.split(b"\r\n\r\n", 1)
                    text = raw.decode("utf-8", "replace")
                    action = (header(text, "action") or "").lower()
                    if action == "login":
                        await self.login_released.wait()
                    writer.write(self.reply(text))
                    if action == "logoff" or (action == "login" and b"Error" in self.reply(text)):
                        await writer.drain()
                        writer.close()
                        return
                await writer.drain()
        except (ConnectionError, OSError):
            pass
        finally:
            conn.closed.set()
            writer.close()


class AmiClient:
    """A dashboard-shaped AMI client for the tests."""

    def __init__(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter, banner: str) -> None:
        self.reader = reader
        self.writer = writer
        self.banner = banner

    @classmethod
    async def connect(cls, port: int, source: str | None = None) -> "AmiClient":
        """Connect to the gate, from `source` if given, and read its greeting."""
        local = (source, 0) if source else None
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", port, local_addr=local), TIMEOUT
        )
        banner = (await asyncio.wait_for(reader.readline(), TIMEOUT)).decode()
        return cls(reader, writer, banner)

    def send_raw(self, data: bytes) -> None:
        """Send bytes exactly as given, for malformed-message tests."""
        self.writer.write(data)

    def send(self, *pairs: tuple[str, str]) -> None:
        """Send one well-formed message."""
        self.send_raw(build(*pairs))

    async def read(self) -> str:
        """The next whole message, including its terminating blank line."""
        data = await asyncio.wait_for(self.reader.readuntil(b"\r\n\r\n"), TIMEOUT)
        return data.decode()

    async def request(self, *pairs: tuple[str, str]) -> str:
        """Send one message and return the next message received."""
        self.send(*pairs)
        return await self.read()

    async def login(self, user: str = "viewer", secret: str = VIEWER_SECRET) -> str:
        """Log in with ActionID login-1 and return the reply."""
        return await self.request(("Action", "Login"), ("Username", user), ("Secret", secret), ("ActionID", "login-1"))

    async def closed(self) -> bool:
        """True once the gate has closed the connection (EOF), False if it stays open."""
        try:
            data = await asyncio.wait_for(self.reader.read(1), TIMEOUT)
        except TimeoutError:
            # Caught first: since 3.11 TimeoutError is an OSError, and a gate that
            # never closes must not pass as one that did.
            return False
        except (ConnectionError, OSError):
            return True
        return data == b""

    async def close(self) -> None:
        """Close the connection from the client side."""
        self.writer.close()
        try:
            await self.writer.wait_closed()
        except (ConnectionError, OSError):
            pass


def default_config(upstream_port: int) -> str:
    """A minimal valid config with one read login and one write login."""
    return textwrap.dedent(f"""\
        [general]
        listen = 127.0.0.1
        port = 0
        upstream_host = 127.0.0.1
        upstream_port = {upstream_port}
        upstream_username = {UPSTREAM_USER}
        upstream_secret = {UPSTREAM_SECRET}

        [login:viewer]
        secret = {VIEWER_SECRET}
        permit = 127.0.0.1
        mode = read

        [login:writer]
        secret = {WRITER_SECRET}
        permit = 127.0.0.0/8
        mode = write
        """)


async def spawn_gate(config_path: Path) -> asyncio.subprocess.Process:
    """Start the gate on a config file, with stdout and stderr merged."""
    return await asyncio.create_subprocess_exec(
        sys.executable, "-I", str(GATE), "--config", str(config_path),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )


class GateProcess:
    """A real gate process started from a config file."""

    def __init__(self, config_text: str) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.config_path = Path(self._dir.name) / "gate.conf"
        self.config_path.write_text(config_text)
        self.process: asyncio.subprocess.Process | None = None
        self.port = 0
        self._lines: list[str] = []
        self._new_line = asyncio.Event()
        self._reader: asyncio.Task | None = None

    async def start(self) -> None:
        """Start the gate and wait for its listening line."""
        self.process = await spawn_gate(self.config_path)
        assert self.process.stdout is not None
        while True:
            line = await asyncio.wait_for(self.process.stdout.readline(), TIMEOUT)
            if not line:
                await self.process.wait()
                raise RuntimeError(f"gate exited {self.process.returncode}: {''.join(self._lines)}")
            text = line.decode("utf-8", "replace")
            self._lines.append(text)
            if "listening on" in text:
                self.port = int(text.rsplit(":", 1)[1].split()[0])
                break
        self._reader = asyncio.create_task(self._collect())

    async def _collect(self) -> None:
        assert self.process and self.process.stdout
        async for line in self.process.stdout:
            self._lines.append(line.decode("utf-8", "replace"))
            self._new_line.set()
        self._new_line.set()  # EOF: wake a waiting reload so it can fail at once

    async def reload(self, config_text: str) -> str:
        """Rewrite the config, send SIGHUP as systemd's reload does, and return the reload's log line.

        Only lines printed after the signal count, so a second reload can't
        match the first one's line.
        """
        self.config_path.write_text(config_text)
        return await self.signal_reload()

    async def signal_reload(self) -> str:
        """Send SIGHUP without touching the file, and return the reload's log line."""
        assert self.process is not None
        seen = len(self._lines)
        self.process.send_signal(signal.SIGHUP)

        async def outcome() -> str:
            nonlocal seen
            while True:
                for line in self._lines[seen:]:
                    if "reloaded" in line or "reload failed" in line:
                        return line
                seen = len(self._lines)
                if self._reader is not None and self._reader.done():
                    raise RuntimeError(f"gate exited during reload: {''.join(self._lines)}")
                self._new_line.clear()
                await self._new_line.wait()
        return await asyncio.wait_for(outcome(), TIMEOUT)

    async def stop(self) -> str:
        """Stop the gate with SIGTERM and return everything it printed."""
        if self.process and self.process.returncode is None:
            self.process.send_signal(signal.SIGTERM)
            await asyncio.wait_for(self.process.wait(), TIMEOUT)
        if self._reader:
            await asyncio.wait_for(self._reader, TIMEOUT)
        self._dir.cleanup()
        return "".join(self._lines)


async def run_gate_to_exit(config_text: str) -> tuple[int, str]:
    """Start a gate expected to exit on its own (a bad config, say); return (exit code, output)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "gate.conf"
        path.write_text(config_text)
        proc = await spawn_gate(path)
        out, _ = await asyncio.wait_for(proc.communicate(), TIMEOUT)
        return proc.returncode or 0, out.decode("utf-8", "replace")


def second_loopback_works() -> bool:
    """Linux routes all of 127.0.0.0/8 to lo, so 127.0.0.2 is a second source."""
    try:
        with socket.socket() as s:
            s.bind(("127.0.0.2", 0))
        return True
    except OSError:
        return False


class GateTestCase(unittest.IsolatedAsyncioTestCase):
    """Starts a fake AMI and a gate in front of it for each test."""

    def make_config(self, upstream_port: int) -> str:
        """The gate's config for this test case; override to vary it."""
        return default_config(upstream_port)

    async def asyncSetUp(self) -> None:
        self.fake = FakeAmi()
        await self.fake.start()
        self.gate = GateProcess(self.make_config(self.fake.port))
        await self.gate.start()
        self.clients: list[AmiClient] = []
        self._output: str | None = None

    async def asyncTearDown(self) -> None:
        for client in self.clients:
            await client.close()
        await self.stop_gate()
        await self.fake.stop()

    async def stop_gate(self) -> str:
        """Stop the gate (once) and return its whole output."""
        if self._output is None:
            self._output = await self.gate.stop()
        return self._output

    async def client(self, source: str | None = None) -> AmiClient:
        """A client connected to the gate, closed at teardown."""
        client = await AmiClient.connect(self.gate.port, source)
        self.clients.append(client)
        return client

    async def logged_in(self, user: str = "viewer", secret: str = VIEWER_SECRET) -> tuple[AmiClient, FakeConnection]:
        """A client logged in through the gate, and the upstream session it got."""
        index = len(self.fake.connections)
        client = await self.client()
        reply = await client.login(user, secret)
        self.assertEqual(header(reply, "response"), "Success", reply)
        return client, await self.fake.wait_connection(index)

    async def assert_refused(
        self, raw: bytes, action_id: str | None, user: str = "viewer", secret: str = VIEWER_SECRET
    ) -> str:
        """Send `raw` from a logged-in client; check it is refused and nothing reaches Asterisk."""
        client, upstream = await self.logged_in(user, secret)
        client.send_raw(raw)
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error", reply)
        self.assertTrue(header(reply, "message"), reply)
        self.assertEqual(header(reply, "actionid"), action_id, reply)
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])
        return reply

    async def sync(self, client: AmiClient, upstream: FakeConnection) -> None:
        """Round-trip a Ping so everything sent before it has reached the fake or been refused."""
        reply = await client.request(("Action", "Ping"), ("ActionID", "sync"))
        self.assertEqual(header(reply, "actionid"), "sync", reply)
        self.assertEqual(upstream.actions()[-1], "Ping")

