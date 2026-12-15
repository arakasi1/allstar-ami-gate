"""The test seam: a real gate process, a fake Asterisk AMI, and an AMI client.

Every test talks to the gate over TCP the way a dashboard would and checks
only two things: what the client got back, and what reached the fake AMI.
"""

from __future__ import annotations

import asyncio
import atexit
import json
import os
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


def outputs(raw: str) -> list[str]:
    """Every Output: line of one AMI message, in order."""
    return [value for name, value in split_headers(raw) if name == "output"]


def build(*pairs: tuple[str, str]) -> bytes:
    """An AMI message from header pairs, CRLF-terminated."""
    return ("".join(f"{k}: {v}\r\n" for k, v in pairs) + "\r\n").encode()


@dataclass
class FakeConnection:
    """One upstream session the gate opened to the fake AMI."""

    writer: asyncio.StreamWriter
    received: bytearray = field(default_factory=bytearray)
    closed: asyncio.Event = field(default_factory=asyncio.Event)
    # Set whenever bytes arrive; a waiter clears it before waiting again.
    arrived: asyncio.Event = field(default_factory=asyncio.Event)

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

    async def flood(self, event: bytes, cap: int = 64 * 1024 * 1024) -> int:
        """Send `event` over and over until the gate stops taking them; return the bytes sent.

        The gate stops reading once its dashboard has stopped reading and every
        buffer between them is full. `cap` keeps a gate that never stops from
        hanging the test.
        """
        sent = 0
        while sent < cap:
            for _ in range(64):
                self.writer.write(event)
                sent += len(event)
            try:
                await asyncio.wait_for(self.writer.drain(), 0.5)
            except TimeoutError:
                return sent
        raise AssertionError(f"the gate took {sent} bytes and kept reading")

    def commands(self) -> list[str]:
        """The Command header of every Command action received so far."""
        return [header(m, "command") or "" for m in self.messages() if header(m, "action") == "Command"]

    async def wait_commands(self, count: int) -> list[str]:
        """Wait until at least `count` Command actions have arrived; return them all."""
        async def enough() -> list[str]:
            while len(self.commands()) < count:
                if self.closed.is_set():
                    raise AssertionError(f"session closed after {self.commands()}")
                self.arrived.clear()
                await self.arrived.wait()
            return self.commands()
        return await asyncio.wait_for(enough(), TIMEOUT)


@dataclass
class Played:
    """One `rpt localplay` as the fake saw it: the file Asterisk would open, read when the command came."""

    node: str
    path: str
    files: dict[str, tuple[int, bytes]]  # by file name: permission bits and contents


class FakeAmi:
    """An in-process Asterisk AMI that records what it gets and answers from a script."""

    BANNER = b"Asterisk Call Manager/9.0.0\r\n"
    # Odd spacing and order on purpose: the gate must forward replies unchanged.
    RPT_STATUS_BODY = b"Response: Success\r\nNode: 1999\r\nConn: 1998   192.0.2.10  0  OUT  00:01:02  ESTABLISHED\r\n"

    def __init__(self) -> None:
        self.connections: list[FakeConnection] = []
        self.new_connection = asyncio.Event()
        self.accept_login = True
        # Clear to withhold the banner, as an Asterisk still starting may.
        self.send_banner = True
        # What each new session is greeted with; a test may set another.
        self.banner = self.BANNER
        # When set, every Command is answered with this error, as Asterisk 20 answers a failing CLI command.
        self.command_error: str | None = None
        # Clear to hold every Login reply until it is set again.
        self.login_released = asyncio.Event()
        self.login_released.set()
        self.played: list[Played] = []
        self.server: asyncio.base_events.Server | None = None
        self.port = 0

    def look_at_sound(self, command: str) -> None:
        """Record what an `rpt localplay <node> <path>` would find: every <path>.<extension>, as Asterisk looks."""
        words = command.split()
        if words[:2] != ["rpt", "localplay"] or len(words) != 4:
            return
        path = Path(words[3])
        files = {
            file.name: (file.stat().st_mode & 0o777, file.read_bytes()) for file in path.parent.glob(f"{path.name}.*")
        }
        self.played.append(Played(words[2], words[3], files))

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
        if action == "command" and self.command_error is not None:
            output = f"Message: Command output follows\r\nOutput: {self.command_error}\r\n"
            return f"Response: Error\r\n{echo}{output}\r\n".encode()
        if action == "command":
            # Distinct from any gate refusal, so a test can tell a forwarded command by its reply.
            return f"Response: Success\r\n{echo}Message: Command output follows\r\nOutput: fake ran it\r\n\r\n".encode()
        return f"Response: Error\r\n{echo}Message: Invalid/unknown command\r\n\r\n".encode()

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        conn = FakeConnection(writer)
        self.connections.append(conn)
        self.new_connection.set()
        if self.send_banner:
            writer.write(self.banner)
        buffer = b""
        try:
            while True:
                chunk = await reader.read(4096)
                if not chunk:
                    break
                conn.received += chunk
                conn.arrived.set()
                buffer += chunk
                while b"\r\n\r\n" in buffer:
                    raw, buffer = buffer.split(b"\r\n\r\n", 1)
                    text = raw.decode("utf-8", "replace")
                    action = (header(text, "action") or "").lower()
                    if action == "login":
                        await self.login_released.wait()
                    if action == "command":
                        self.look_at_sound(header(text, "command") or "")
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
            conn.arrived.set()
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


class StalledDashboard:
    """A dashboard that logs in with events on and then reads nothing, as a frozen browser does.

    A plain socket, not asyncio streams: a StreamReader keeps reading in the
    background, so it would never stall.
    """

    def __init__(self, sock: socket.socket, reply: bytes) -> None:
        self.sock = sock
        self.reply = reply

    @classmethod
    async def connect(cls, port: int, user: str, secret: str) -> "StalledDashboard":
        """Connect, log in with events on, and read only the greeting and the login reply."""
        sock = socket.socket()
        # Small, so the gate's queue to it backs up after a few events rather than megabytes.
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_RCVBUF, 4096)
        sock.setblocking(False)
        loop = asyncio.get_running_loop()
        try:
            await asyncio.wait_for(loop.sock_connect(sock, ("127.0.0.1", port)), TIMEOUT)
            login = build(
                ("Action", "Login"), ("Username", user), ("Secret", secret), ("Events", "on"), ("ActionID", "login-1")
            )
            await loop.sock_sendall(sock, login)
            received = b""
            # The greeting is one line; the login reply ends with a blank line.
            while b"\r\n\r\n" not in received:
                chunk = await asyncio.wait_for(loop.sock_recv(sock, 1), TIMEOUT)
                if not chunk:
                    raise AssertionError(f"gate closed during login: {received!r}")
                received += chunk
        except BaseException:
            sock.close()
            raise
        return cls(sock, received)

    async def read_rest(self, seconds: float = 2.0) -> tuple[int, str]:
        """Read everything the gate still delivers, for up to `seconds`.

        Returns the bytes read and how the connection ended in that time:
        "reset", "eof", or "open" if it hadn't ended.
        """
        loop = asyncio.get_running_loop()
        end = loop.time() + seconds
        total = 0
        while True:
            try:
                chunk = await asyncio.wait_for(loop.sock_recv(self.sock, 65536), max(0.0, end - loop.time()))
            except TimeoutError:
                # Caught first: since 3.11 TimeoutError is an OSError.
                return total, "open"
            except ConnectionResetError:
                return total, "reset"
            if not chunk:
                return total, "eof"
            total += len(chunk)

    def close(self) -> None:
        """Close the socket."""
        self.sock.close()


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


# Starts the gate with its node-stats readers pointed at a FakeSystem: the
# /proc and /sys paths move into the fake's root, and os.statvfs, os.getloadavg
# and os.cpu_count answer from its figures.json, reread on every call. Only the
# gate's own process is patched; what it sends still goes through the seam.
LAUNCHER = """\
import asyncio, json, os, resource, sys, warnings
# Shown, not ignored: an unclosed StreamWriter is a session the gate forgot to close.
warnings.simplefilter("always", ResourceWarning)
root, gate_dir = sys.argv[1], sys.argv[2]
sys.path.insert(0, gate_dir)
import allstar_ami_gate as gate

def figures():
    with open(os.path.join(root, "figures.json"), encoding="utf-8") as handle:
        return json.load(handle)

def statvfs(path):
    disk = figures()["disk"]
    if disk is None or path != "/":
        raise OSError(2, "No such file or directory")
    size = disk["frsize"]
    return os.statvfs_result((size, size, disk["blocks"], disk["bfree"], disk["bavail"], 0, 0, 0, 0, 255))

def getloadavg():
    load = figures()["load"]
    if load is None:
        raise OSError("Load average was unobtainable")
    return tuple(load)

os.statvfs = statvfs
os.getloadavg = getloadavg
os.cpu_count = lambda: figures()["cores"]
gate.PROC_UPTIME = os.path.join(root, "proc", "uptime")
gate.HWMON_DIR = os.path.join(root, "sys", "class", "hwmon")
gate.THERMAL_DIR = os.path.join(root, "sys", "class", "thermal")
# The real floor would hold each test for half a minute.
gate.NODE_STATS_MIN_INTERVAL = 0.0

# FakeSystem.set_constants: limits a test can't wait out or reach, such as the time a rendered text is kept.
constants_path = os.path.join(root, "constants.json")
if os.path.exists(constants_path):
    with open(constants_path, encoding="utf-8") as handle:
        for name, value in json.load(handle).items():
            assert hasattr(gate, name), name
            setattr(gate, name, value)

# FakeSystem.fail_stats_start: node stats then fail to start, as an unexpected error would.
start_stats = gate.StatsPublisher.__init__
def failing_start(self, *args, **kwargs):
    if os.path.exists(os.path.join(root, "fail-stats-start")):
        raise RuntimeError("node stats made to fail by the test")
    start_stats(self, *args, **kwargs)
gate.StatsPublisher.__init__ = failing_start

# A whole minute would hold each test that waits for a refusal summary.
gate.REFUSAL_PERIOD = 1.0

# FakeSystem.limit_files: once listening, the gate may open only that many more
# files, so a few idle connections use up its file descriptors.
start_server = asyncio.start_server
async def limited_start_server(*args, **kwargs):
    server = await start_server(*args, **kwargs)
    spare_path = os.path.join(root, "files-spare")
    if os.path.exists(spare_path):
        with open(spare_path, encoding="utf-8") as handle:
            spare = int(handle.read())
        _, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
        resource.setrlimit(resource.RLIMIT_NOFILE, (len(os.listdir("/proc/self/fd")) + spare, hard))
    return server
asyncio.start_server = limited_start_server
sys.exit(gate.main(sys.argv[3:]))
"""


class FakeSystem:
    """The machine a gate under test reads its node stats from.

    The defaults give the figures of the issue's example: up 8 hours 16
    minutes, load 0.11 0.13 0.12, 4 cores, 7.9G of / used (15%) with 48G
    available, and no temperature sensor until a test adds one.
    """

    def __init__(self) -> None:
        self._dir = tempfile.TemporaryDirectory()
        self.root = Path(self._dir.name)
        (self.root / "proc").mkdir()
        (self.root / "sys" / "class" / "hwmon").mkdir(parents=True)
        (self.root / "sys" / "class" / "thermal").mkdir(parents=True)
        self.figures: dict = {}
        self.set_uptime("29760.42 51234.10\n")
        # 4 KiB blocks: 7.85 GiB used, 47.5 GiB available to users, plus reserved blocks.
        self.set_figures(
            load=[0.11, 0.13, 0.12],
            cores=4,
            disk={"frsize": 4096, "blocks": 15209682, "bfree": 13151840, "bavail": 12451840},
        )

    def set_figures(self, **figures: object) -> None:
        """Change load ([1, 5, 15] or None), cores (int or None) or disk (statvfs fields or None)."""
        self.figures.update(figures)
        self._replace(self.root / "figures.json", json.dumps(self.figures))

    def set_uptime(self, text: str | None) -> None:
        """Write /proc/uptime as given, or remove it."""
        path = self.root / "proc" / "uptime"
        if text is None:
            path.unlink(missing_ok=True)
        else:
            self._replace(path, text)

    def fail_stats_start(self) -> None:
        """Make every later start of the gate's node stats raise an unexpected error."""
        (self.root / "fail-stats-start").touch()

    def set_constants(self, **constants: float) -> None:
        """Start the gate with these module constants changed."""
        self._replace(self.root / "constants.json", json.dumps(constants))

    def limit_files(self, spare: int) -> None:
        """Let the gate, once listening, open only `spare` more files (Linux: needs /proc/self/fd)."""
        (self.root / "files-spare").write_text(f"{spare}\n")

    @staticmethod
    def _replace(path: Path, text: str) -> None:
        """Write a file whole, so a gate reading it mid-write never sees it empty."""
        part = path.with_name(path.name + ".part")
        part.write_text(text)
        os.replace(part, path)

    def add_hwmon(self, name: str, *sensors: tuple[str, str | None]) -> None:
        """Add an hwmon device; each sensor is (temp*_input contents, label or None)."""
        hwmon = self.root / "sys" / "class" / "hwmon"
        device = hwmon / f"hwmon{len(list(hwmon.iterdir()))}"
        device.mkdir()
        (device / "name").write_text(f"{name}\n")
        for number, (value, label) in enumerate(sensors, start=1):
            (device / f"temp{number}_input").write_text(f"{value}\n")
            if label is not None:
                (device / f"temp{number}_label").write_text(f"{label}\n")

    def add_thermal_zone(self, value: str) -> None:
        """Add a thermal zone whose temp file holds `value` (millidegrees)."""
        thermal = self.root / "sys" / "class" / "thermal"
        zone = thermal / f"thermal_zone{len(list(thermal.iterdir()))}"
        zone.mkdir()
        (zone / "temp").write_text(f"{value}\n")

    def cleanup(self) -> None:
        """Remove the fake tree."""
        self._dir.cleanup()


# Every gate process the tests start, so any one a failed test left running is
# killed when the run ends; a gate left behind keeps listening on its port.
# Pids, not Process objects, so no finished process is kept from being collected.
_SPAWNED: list[int] = []


@atexit.register
def _kill_leftover_gates() -> None:
    for pid in _SPAWNED:
        try:
            # Only a child that is still running is killed: waitpid fails for one
            # already reaped, whose pid another process may have since taken.
            if os.waitpid(pid, os.WNOHANG) == (0, 0):
                os.kill(pid, signal.SIGKILL)
                os.waitpid(pid, 0)
        except (ChildProcessError, ProcessLookupError):
            pass


async def spawn_gate(config_path: Path, system: FakeSystem | None = None) -> asyncio.subprocess.Process:
    """Start the gate on a config file, with stdout and stderr merged.

    With `system`, the gate reads its node stats from that fake machine.
    """
    if system is None:
        program = [str(GATE)]
    else:
        program = ["-c", LAUNCHER, str(system.root), str(GATE.parent)]
    process = await asyncio.create_subprocess_exec(
        sys.executable, "-I", *program, "--config", str(config_path),
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.STDOUT,
    )
    _SPAWNED.append(process.pid)
    return process


async def reap(process: asyncio.subprocess.Process) -> None:
    """Kill a gate process if it is still running and wait for it to exit."""
    if process.returncode is None:
        try:
            process.kill()
        except ProcessLookupError:
            pass
    await asyncio.wait_for(process.wait(), TIMEOUT)


class GateProcess:
    """A real gate process started from a config file."""

    def __init__(self, config_text: str, system: FakeSystem | None = None) -> None:
        self.system = system
        self._dir = tempfile.TemporaryDirectory()
        self.config_path = Path(self._dir.name) / "gate.conf"
        self.config_path.write_text(config_text)
        self.process: asyncio.subprocess.Process | None = None
        self.port = 0
        self._lines: list[str] = []
        self._new_line = asyncio.Event()
        self._reader: asyncio.Task | None = None

    async def start(self) -> None:
        """Start the gate and wait for its listening line; if it never comes, kill the gate."""
        self.process = await spawn_gate(self.config_path, self.system)
        assert self.process.stdout is not None
        try:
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
        except BaseException:
            await self.kill()
            raise
        self._reader = asyncio.create_task(self._collect())

    async def _collect(self) -> None:
        assert self.process and self.process.stdout
        async for line in self.process.stdout:
            self._lines.append(line.decode("utf-8", "replace"))
            self._new_line.set()
        self._new_line.set()  # EOF: wake a waiting reload so it can fail at once

    def output(self) -> str:
        """Everything the gate has printed so far."""
        return "".join(self._lines)

    async def wait_output(self, text: str, count: int = 1) -> str:
        """Wait until `text` has appeared in at least `count` lines; return the output so far."""
        async def seen() -> str:
            while sum(text in line for line in self._lines) < count:
                if self._reader is not None and self._reader.done():
                    raise AssertionError(f"gate exited before {text!r}: {self.output()}")
                self._new_line.clear()
                await self._new_line.wait()
            return self.output()
        return await asyncio.wait_for(seen(), TIMEOUT)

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
        """Stop the gate with SIGTERM and return everything it printed.

        A gate that doesn't stop in time is killed, and the test fails.
        """
        try:
            if self.process and self.process.returncode is None:
                self.process.send_signal(signal.SIGTERM)
                try:
                    await asyncio.wait_for(self.process.wait(), TIMEOUT)
                except TimeoutError:
                    raise AssertionError(f"gate still running {TIMEOUT:g} s after SIGTERM; killed: {self.output()}") from None
            if self._reader:
                await asyncio.wait_for(self._reader, TIMEOUT)
        finally:
            await self.kill()
        return "".join(self._lines)

    async def kill(self) -> None:
        """Kill the gate if it is still running, reap it and remove its config; safe to call again."""
        try:
            if self.process is not None:
                await reap(self.process)
        finally:
            if self._reader is not None and not self._reader.done():
                self._reader.cancel()
            self._dir.cleanup()


async def run_gate_to_exit(config_text: str) -> tuple[int, str]:
    """Start a gate expected to exit on its own (a bad config, say); return (exit code, output)."""
    with tempfile.TemporaryDirectory() as tmp:
        path = Path(tmp) / "gate.conf"
        path.write_text(config_text)
        proc = await spawn_gate(path)
        try:
            out, _ = await asyncio.wait_for(proc.communicate(), TIMEOUT)
        finally:
            await reap(proc)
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

    def make_system(self) -> FakeSystem | None:
        """A fake machine for the gate's node stats, or None for the real one."""
        return None

    async def asyncSetUp(self) -> None:
        self.fake = FakeAmi()
        await self.fake.start()
        # Cleanups run even when setUp or tearDown fails, so no gate outlives its test.
        self.addAsyncCleanup(self.fake.stop)
        self.system = self.make_system()
        if self.system is not None:
            self.addCleanup(self.system.cleanup)
        self.clients: list[AmiClient] = []
        self._output: str | None = None
        self.gate = GateProcess(self.make_config(self.fake.port), self.system)
        self.addAsyncCleanup(self.gate.kill)
        await self.gate.start()

    async def asyncTearDown(self) -> None:
        for client in self.clients:
            await client.close()
        await self.stop_gate()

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

