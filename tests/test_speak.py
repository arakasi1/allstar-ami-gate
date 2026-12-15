"""Speech: `gate render` makes a text into audio, and `gate speak` plays it on the node's own RF.

The text-to-speech and sox programs are fakes the test puts in the config.
What they were run with is read from the files they leave.
"""

from __future__ import annotations

import asyncio
import json
import os
import re
import sys
import tempfile
from pathlib import Path

from tests.harness import TIMEOUT, VIEWER_SECRET, WRITER_SECRET, AmiClient, FakeSystem, header, outputs
from tests.test_link_commands import LinkTestCase

# Reads the text as piper does and "speaks" it as bytes a test can read back.
# Files in its folder steer it: hold (wait until it is gone), helper (leave a
# process behind), fail (exit 1, complaining), size (make that many bytes instead).
FAKE_TTS = """\
import json, os, subprocess, sys, time
here = os.path.dirname(os.path.abspath(__file__))
def there(name):
    return os.path.exists(os.path.join(here, name))
text = sys.stdin.buffer.read()
with open("/proc/self/oom_score_adj") as handle:
    oom = int(handle.read())
with open(os.path.join(here, "runs"), "a", encoding="utf-8") as runs:
    runs.write(json.dumps({"args": sys.argv[1:], "text": text.decode(), "env": sorted(os.environ), "oom": oom}) + "\\n")
if there("helper"):
    # One that outlives the program without holding its output open.
    quiet = subprocess.DEVNULL
    child = subprocess.Popen(
        [sys.executable, "-c", "import time; time.sleep(60)"], stdin=quiet, stdout=quiet, stderr=quiet
    )
    with open(os.path.join(here, "pids"), "w") as pids:
        pids.write(str(child.pid))
if there("hold"):
    # A helper process, as a wrapper script around the real program has.
    child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(60)"])
    with open(os.path.join(here, "pids.part"), "w") as pids:
        pids.write(f"{os.getpid()} {child.pid}")
    os.rename(os.path.join(here, "pids.part"), os.path.join(here, "pids"))
    while there("hold"):
        time.sleep(0.01)
    child.kill()
if there("fail"):
    print("loading the voice\\ncannot load the voice", file=sys.stderr)
    sys.exit(1)
if there("size"):
    with open(os.path.join(here, "size")) as size:
        sys.stdout.buffer.write(b"x" * int(size.read()))
else:
    sys.stdout.buffer.write(b"wav of " + text)
"""
# Stands in for sox: checks it is asked for what Asterisk plays, 8 kHz mono mu-law.
FAKE_SOX = """\
import sys
if sys.argv[1:] != "-t wav - -r 8000 -c 1 -t ul -".split():
    sys.exit(f"unexpected arguments {sys.argv[1:]}")
sys.stdout.buffer.write(sys.stdin.buffer.read().replace(b"wav of ", b"mu-law of "))
"""


SECOND_SECRET = "second-S3cret"


class SpeakTestCase(LinkTestCase):
    """A gate with [speak] as a test sets it, on fake programs and a folder of its own for the rendered audio."""

    SPEAK = "yes"
    EXTRA = ""
    # Gate constants a test needs shorter, as (name, value).
    CONSTANTS: dict[str, float] = {}

    async def asyncSetUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.rendered = self.root / "rendered"
        self.rendered.mkdir()
        self.tts = self.root / "tts.py"
        self.tts.write_text(FAKE_TTS)
        self.voice = self.root / "voice.onnx"
        self.voice.write_bytes(b"a voice")
        self.sox = self.root / "sox"
        self.sox.write_text(f"#!{sys.executable}\n{FAKE_SOX}")
        self.sox.chmod(0o755)
        # As the unit's UMask=0077 has it: nothing the gate writes is readable by others unless it says so.
        umask = os.umask(0o077)
        try:
            await super().asyncSetUp()
        finally:
            os.umask(umask)

    def make_system(self) -> FakeSystem | None:
        if not self.CONSTANTS:
            return None
        system = FakeSystem()
        system.set_constants(**self.CONSTANTS)
        return system

    def make_config(self, upstream_port: int) -> str:
        return super().make_config(upstream_port) + (
            f"\n[speak]\nenabled = {self.SPEAK}\nfolder = {self.rendered}\nsox = {self.sox}\n"
            f"command = {sys.executable} {self.tts} --model {self.voice} --output_file -\n{self.EXTRA}"
        )

    def steer(self, name: str, text: str = "") -> None:
        """Make the fake text-to-speech hold, fail or grow (see FAKE_TTS)."""
        (self.root / name).write_text(text)

    def pids(self) -> list[int]:
        """The processes the fake text-to-speech said it is made of."""
        return [int(pid) for pid in (self.root / "pids").read_text().split()]

    def runs(self) -> list[dict]:
        """How the fake text-to-speech was run, each time."""
        path = self.root / "runs"
        return [json.loads(line) for line in path.read_text().splitlines()] if path.exists() else []

    async def render(self, text: str = "hello", node: str = "1999") -> str:
        """Have a text rendered, and return the id it is spoken by."""
        reply, _, _ = await self.command(f"gate render {node} {text}")
        self.assertEqual(header(reply, "response"), "Success", reply)
        return self.rendered_id(reply)

    def rendered_id(self, reply: str) -> str:
        """The id in a `gate render` reply."""
        output, = outputs(reply)
        match = re.fullmatch(r"id=([0-9a-f]{16}) seconds=[0-9.]+ expires=[0-9.]+", output)
        assert match, output
        return match[1]

    async def assert_no_such_text(self, text: str, user: str = "writer", secret: str = WRITER_SECRET) -> None:
        """A `gate speak` is refused without saying whether its id exists at all."""
        reply = await self.assert_command_refused(text, user, secret)
        self.assertEqual(
            header(reply, "message"), "no text with that id is waiting; it may have been spoken already or expired"
        )

    async def speaking(self, text: str) -> AmiClient:
        """A client whose `text` command is being rendered by a program that holds until told otherwise."""
        self.steer("hold")
        client, _ = await self.logged_in("writer", WRITER_SECRET)
        client.send(("Action", "Command"), ("Command", text), ("ActionID", "held"))
        await self.until(lambda: (self.root / "pids").exists())
        return client

    @staticmethod
    async def until(condition) -> None:
        """Wait until `condition()` is true."""
        async with asyncio.timeout(TIMEOUT):
            while not condition():
                await asyncio.sleep(0.01)


class SpeakOnTests(SpeakTestCase):
    async def test_a_text_is_rendered_first_and_played_only_when_asked(self) -> None:
        # Rendering can take a minute, so a dashboard must be able to wait for a pause after it.
        reply, client, upstream = await self.command("gate render 1999  Good evening.  The net's at 7:45! ")
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual(header(reply, "actionid"), "c1", reply)
        ident = self.rendered_id(reply)
        # A few dozen bytes of mu-law, at 8000 a second.
        self.assertIn(" seconds=0.0 expires=600", outputs(reply)[0])
        run, = self.runs()
        self.assertEqual(run["text"], "Good evening. The net's at 7:45!\n")
        self.assertEqual(run["args"], ["--model", str(self.voice), "--output_file", "-"])
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])

        # Another session of the same login may play it.
        reply, _, upstream = await self.command(f"gate speak 1999 {ident}")
        self.assertEqual(header(reply, "output"), "fake ran it", reply)
        self.assertEqual(header(reply, "actionid"), "c1", reply)
        played, = self.fake.played
        self.assertEqual(played.node, "1999")
        self.assertEqual(Path(played.path).parent, self.rendered)
        # Asterisk runs as another user, so the file must be readable by all. The
        # folder can be listed by all too, so the name must not give the id away.
        name = Path(played.path).name
        self.assertNotIn(ident, name)
        self.assertEqual(played.files, {f"{name}.ul": (0o644, b"mu-law of Good evening. The net's at 7:45!\n")})
        self.assertEqual(
            upstream.messages()[1:], [f"Action: Command\r\nCommand: rpt localplay 1999 {played.path}\r\nActionID: c1"]
        )

    async def test_an_id_is_played_once(self) -> None:
        ident = await self.render()
        reply, _, _ = await self.command(f"gate speak 1999 {ident}")
        self.assertEqual(header(reply, "response"), "Success", reply)
        await self.assert_no_such_text(f"gate speak 1999 {ident}")
        self.assertEqual(len(self.fake.played), 1)

    async def test_what_is_not_a_waiting_id_is_refused(self) -> None:
        ident = await self.render()
        file = next(self.rendered.iterdir())
        for other in (
            "0123456789abcdef", ident[:-1], f"{ident}0", ident.upper() + "x", "hello", file.stem, f"../{file.name}",
            str(file.with_suffix("")), "/etc/passwd", "..", "*",
        ):
            with self.subTest(other=other):
                await self.assert_no_such_text(f"gate speak 1999 {other}")
        for text in (f"gate speak 1999 {ident} again", "gate speak 1999", f"gate speak {ident}", "gate speak 1999 hi there"):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text)
                self.assertEqual(header(reply, "message"), "Command not permitted by the gate")
        self.assertEqual(self.fake.played, [])
        # None of it used the id up.
        reply, _, _ = await self.command(f"gate speak 1999 {ident}")
        self.assertEqual(header(reply, "response"), "Success", reply)

    async def assert_text_refused(self, text: str, message: str) -> None:
        """`text` is refused with `message`, and neither program nor Asterisk sees it."""
        reply = await self.assert_command_refused(f"gate render 1999 {text}")
        self.assertEqual(header(reply, "message"), message)
        self.assertEqual(self.runs(), [])

    async def test_a_character_outside_the_allowed_set_is_refused(self) -> None:
        for text, shown in (
            ("<speak>hello</speak>", "<"), ("[[h@loU]]", "["), ("a | b", "|"), ("a\\b", "\\"), ("`id`", "`"),
            ("a; {b}", "{"), ("a = b", "="), ("rock \U0001f3b8 roll", "\U0001f3b8"),
            # Not printable, so named by number: some readers would take these for a line break.
            ("a\u2060b", "U+2060"), ("a\x9bb", "U+009B"),
        ):
            with self.subTest(text=text):
                await self.assert_text_refused(text, f"the text has a character that can't be spoken: {shown}")

    async def test_a_text_with_nothing_to_say_is_refused(self) -> None:
        for text in ("...", "- - -"):
            with self.subTest(text=text):
                await self.assert_text_refused(text, "the text has no letter or digit to speak")
        reply = await self.assert_command_refused("gate render 1999 ")
        self.assertEqual(header(reply, "message"), "Command not permitted by the gate")

    async def test_a_text_is_at_most_max_chars_long(self) -> None:
        await self.assert_text_refused("a" * 301, "the text is longer than 300 characters")
        reply, _, _ = await self.command(f"gate render 1999 {'a' * 300}")
        self.assertEqual(header(reply, "response"), "Success", reply)

    async def test_a_text_is_data_never_a_command_line_or_an_option(self) -> None:
        for text in (
            "$(touch owned)", "a; touch owned", "a && touch owned", "--output-file /etc/passwd", "-h", "'\"",
            "Ol\u00e9, 73 de \u00c5sa \u2013 it\u2019s 50% & 20\u00b0!",
        ):
            with self.subTest(text=text):
                before = len(self.runs())
                # Spoken at once, so they don't pile up waiting.
                await self.command(f"gate speak 1999 {await self.render(f'x {text}')}")
                run = self.runs()[before]
                self.assertEqual(run["text"], f"x {text}\n")
                self.assertEqual(run["args"], ["--model", str(self.voice), "--output_file", "-"])
        self.assertEqual(sorted(p.name for p in self.root.iterdir() if "owned" in p.name), [])

    async def test_only_a_write_login_on_a_local_node(self) -> None:
        reply = await self.assert_command_refused("gate render 1999 hello", "viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "login is read-only")
        reply = await self.assert_command_refused("gate render 1998 hello")
        self.assertEqual(header(reply, "message"), "1998 is not a local node")
        ident = "0123456789abcdef"
        reply = await self.assert_command_refused(f"gate speak 1999 {ident}", "viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "login is read-only")
        reply = await self.assert_command_refused(f"gate speak 1998 {ident}")
        self.assertEqual(header(reply, "message"), "1998 is not a local node")
        self.assertEqual(self.runs(), [])

    async def test_speak_does_not_turn_on_play(self) -> None:
        for text in ("gate play 1999 net-soon", "gate sounds 1999"):
            reply = await self.assert_command_refused(text)
            self.assertEqual(header(reply, "message"), "play is not enabled")

    async def test_the_programs_get_none_of_the_gates_environment(self) -> None:
        await self.command("gate render 1999 hello")
        # LC_CTYPE is Python's own doing, in the fake.
        self.assertEqual(set(self.runs()[0]["env"]) - {"LC_CTYPE"}, {"PATH", "LANG"})

    async def test_the_programs_are_the_first_to_go_when_memory_runs_out(self) -> None:
        await self.render()
        self.assertEqual(self.runs()[0]["oom"], 1000)

    async def test_a_helper_the_program_leaves_behind_is_killed(self) -> None:
        self.steer("helper")
        await self.render()
        pids = self.pids()
        await self.until(lambda: not any(running(pid) for pid in pids))

    async def test_speech_is_logged_with_its_text(self) -> None:
        ident = await self.render(" The net  starts soon")
        await self.command(f"gate speak 1999 {ident}")
        await self.assert_command_refused("gate render 1999 a < b")
        await self.assert_command_refused("gate render 1999 hello", "viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assertIn(
            'INFO: allowed: login="writer" source=127.0.0.1 command="gate render 1999 The net starts soon"'
            f' reason="speak" id="{ident}"', out,
        )
        self.assertIn(
            f'INFO: allowed: login="writer" source=127.0.0.1 command="gate speak 1999 {ident}"'
            ' reason="speak" text="The net starts soon"', out,
        )
        self.assertIn(
            'WARNING: refused: login="writer" source=127.0.0.1 action="Command" command="gate render 1999 a < b"'
            ' reason="the text has a character that can\'t be spoken: <"', out,
        )
        self.assertIn('command="gate render 1999 hello" reason="login is read-only"', out)


class ShorterTextTests(SpeakTestCase):
    EXTRA = "max_chars = 5\n"

    async def test_max_chars_counts_the_text_once_its_spaces_are_collapsed(self) -> None:
        reply = await self.assert_command_refused("gate render 1999 abcdef")
        self.assertEqual(header(reply, "message"), "the text is longer than 5 characters")
        reply, _, _ = await self.command("gate render 1999 ab   cd")
        self.assertEqual(header(reply, "response"), "Success", reply)


class LongestTextTests(SpeakTestCase):
    EXTRA = "max_chars = 480\n"

    async def test_the_longest_text_of_accented_letters_fits_the_line_limit(self) -> None:
        reply, _, _ = await self.command(f"gate render 1999 {chr(0xe9) * 480}")
        self.assertEqual(header(reply, "response"), "Success", reply)


class SpeakOffTests(SpeakTestCase):
    SPEAK = "no"

    async def test_speak_is_refused_and_nothing_runs(self) -> None:
        for text in ("gate render 1999 hello", "gate speak 1999 0123456789abcdef"):
            reply = await self.assert_command_refused(text)
            self.assertEqual(header(reply, "message"), "speak is not enabled")
        self.assertEqual(self.runs(), [])


def running(pid: int) -> bool:
    """True if a process still runs; a killed one waiting to be reaped doesn't."""
    try:
        state = Path(f"/proc/{pid}/stat").read_text().rpartition(")")[2].split()[0]
    except (FileNotFoundError, ProcessLookupError):
        # Gone before the file was opened, or between opening and reading it.
        return False
    return state != "Z"


class RenderFailureTests(SpeakTestCase):
    async def assert_not_rendered(self, message: str) -> None:
        """A text is refused with `message` after its program ran, and leaves no file behind."""
        reply = await self.assert_command_refused("gate render 1999 hello")
        self.assertEqual(header(reply, "message"), message)
        self.assertEqual(list(self.rendered.iterdir()), [])

    async def test_a_failing_program_is_reported_and_its_complaint_logged(self) -> None:
        self.steer("fail")
        await self.assert_not_rendered("the text-to-speech program failed")
        out = await self.stop_gate()
        self.assertIn('ERROR: speak: the text-to-speech program failed: exit=1 said="cannot load the voice"', out)
        self.assertIn('command="gate render 1999 hello" reason="the text-to-speech program failed"', out)
        self.assertNotIn("allowed:", out)

    async def test_a_program_that_makes_no_sound_is_reported(self) -> None:
        self.steer("size", "0")
        await self.assert_not_rendered("the text-to-speech program made no sound")

    async def test_a_text_that_takes_over_a_minute_to_say_is_refused(self) -> None:
        self.steer("size", str(60 * 8000 + 1))
        await self.assert_not_rendered("the text takes longer than 60 seconds to say")

    async def test_a_program_that_never_stops_talking_is_cut_off(self) -> None:
        self.steer("size", str(64 * 1024 * 1024))
        await self.assert_not_rendered("the text takes longer than 60 seconds to say")

    async def test_the_next_text_is_spoken_after_a_failure(self) -> None:
        self.steer("fail")
        await self.assert_not_rendered("the text-to-speech program failed")
        (self.root / "fail").unlink()
        reply, _, _ = await self.command("gate render 1999 hello")
        self.assertEqual(header(reply, "response"), "Success", reply)

    async def test_a_missing_program_voice_or_folder_is_named(self) -> None:
        for path, message in (
            (self.sox, f"{self.sox} can't be run"),
            (self.voice, f"{self.voice} can't be read"),
            (self.rendered, f"the gate can't write in {self.rendered}"),
        ):
            with self.subTest(path=path.name):
                path.rename(self.root / "away")
                reply = await self.assert_command_refused("gate render 1999 hello")
                self.assertEqual(header(reply, "message"), message)
                (self.root / "away").rename(path)
        self.assertEqual(self.runs(), [])


class SlowRenderTests(SpeakTestCase):
    CONSTANTS = {"RENDER_TIMEOUT": 2}

    async def test_a_render_that_takes_too_long_is_killed_with_its_helpers(self) -> None:
        client = await self.speaking("gate render 1999 hello")
        reply = await client.read()
        self.assertEqual(header(reply, "response"), "Error", reply)
        self.assertEqual(header(reply, "message"), "rendering took longer than 2 seconds")
        pids = self.pids()
        await self.until(lambda: not any(running(pid) for pid in pids))


class RenderingTests(SpeakTestCase):
    def make_config(self, upstream_port: int) -> str:
        text = super().make_config(upstream_port).replace("local_nodes = 1999", "local_nodes = 1999, 1998")
        return f"{text}\n[login:second]\nsecret = {SECOND_SECRET}\npermit = 127.0.0.1\nmode = write\n"

    async def test_an_id_works_only_for_its_own_login_and_node(self) -> None:
        ident = await self.render()
        for text, user, secret in (
            (f"gate speak 1999 {ident}", "second", SECOND_SECRET), (f"gate speak 1998 {ident}", "writer", WRITER_SECRET),
        ):
            with self.subTest(text=text, user=user):
                await self.assert_no_such_text(text, user, secret)
        reply, _, _ = await self.command(f"gate speak 1999 {ident}")
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual([played.node for played in self.fake.played], ["1999"])

    async def test_one_text_at_a_time_per_node(self) -> None:
        first = await self.speaking("gate render 1999 first")
        reply, _, _ = await self.command("gate render 1999 second")
        self.assertEqual(header(reply, "message"), "1999 is already rendering a text; try again when it is done")
        self.assertEqual([run["text"] for run in self.runs()], ["first\n"])
        # Another node's text needn't wait.
        other, _ = await self.logged_in("writer", WRITER_SECRET)
        other.send(("Action", "Command"), ("Command", "gate render 1998 third"), ("ActionID", "other"))
        await self.until(lambda: len(self.runs()) == 2)
        (self.root / "hold").unlink()
        for client in (first, other):
            self.assertEqual(header(await client.read(), "response"), "Success")
        reply, _, _ = await self.command("gate render 1999 fourth")
        self.assertEqual(header(reply, "response"), "Success", reply)

    async def test_a_reload_that_turns_speak_off_stops_a_text_being_rendered(self) -> None:
        client = await self.speaking("gate render 1999 hello")
        self.assertIn("reloaded", await self.gate.reload(
            self.make_config(self.fake.port).replace("[speak]\nenabled = yes", "[speak]\nenabled = no")
        ))
        (self.root / "hold").unlink()
        reply = await client.read()
        self.assertEqual(header(reply, "message"), "speak is not enabled", reply)
        self.assertEqual(self.fake.played, [])
        self.assertEqual(list(self.rendered.iterdir()), [])

    async def assert_render_dropped(self, reason: str) -> None:
        """The held text, its session now over, is finished, thrown away and logged as refused for `reason`."""
        (self.root / "hold").unlink()
        out = await self.gate.wait_output(reason)
        self.assertIn(f'command="gate render 1999 hello" reason="{reason}"', out)
        self.assertNotIn("allowed:", out)
        self.assertEqual(list(self.rendered.iterdir()), [])
        # The node is free for the next one.
        await self.render()

    async def test_a_text_rendered_after_asterisk_has_gone_is_dropped(self) -> None:
        client = await self.speaking("gate render 1999 hello")
        self.fake.connections[0].writer.close()
        self.assertTrue(await client.closed())
        await self.assert_render_dropped("Asterisk closed the session")

    async def test_a_text_rendered_after_the_dashboard_has_gone_is_dropped(self) -> None:
        # One that gave up waiting never learns the id, and would fill the places for waiting texts.
        for closes, parting in enumerate((b"", b"Action: Logoff\r\n\r\n"), start=1):
            with self.subTest(parting=parting):
                client = await self.speaking("gate render 1999 hello")
                # A Logoff waits unread behind the render, and mustn't hide the close.
                client.send_raw(parting)
                await client.close()
                # The gate learns of both in order, so once this is answered it has seen the close.
                other, upstream = await self.logged_in("second", SECOND_SECRET)
                await self.sync(other, upstream)
                (self.root / "hold").unlink()
                await self.gate.wait_output("the dashboard closed the connection", closes)
                (self.root / "pids").unlink()
        out = await self.stop_gate()
        self.assertEqual(
            out.count('command="gate render 1999 hello" reason="the dashboard closed the connection"'), 2, out
        )
        self.assertNotIn("allowed:", out)

    async def test_a_revoked_login_takes_its_rendering_with_it(self) -> None:
        await self.speaking("gate render 1999 hello")
        pids = self.pids()
        self.assertIn("reloaded", await self.gate.reload(
            self.make_config(self.fake.port).replace(WRITER_SECRET, "another-S3cret")
        ))
        await self.until(lambda: not any(running(pid) for pid in pids))
        out = await self.stop_gate()
        self.assertIn('command="gate render 1999 hello" reason="session ended while the text was being rendered"', out)
        self.assertEqual(self.fake.played, [])

    async def test_stopping_the_gate_kills_a_render_and_removes_its_files(self) -> None:
        await self.command("gate render 1999 hello")
        self.assertEqual(len(list(self.rendered.iterdir())), 1)
        await self.speaking("gate render 1999 hello again")
        pids = self.pids()
        await self.stop_gate()
        await self.until(lambda: not any(running(pid) for pid in pids))
        self.assertEqual(list(self.rendered.iterdir()), [])


class KeepLimitTests(SpeakTestCase):
    CONSTANTS = {"MAX_KEPT_PER_NODE": 3, "MAX_UNSPOKEN_PER_NODE": 2}

    async def test_only_so_many_texts_wait_unspoken_and_so_many_are_kept(self) -> None:
        first, _ = await self.render(), await self.render()
        reply = await self.assert_command_refused("gate render 1999 hello")
        self.assertEqual(
            header(reply, "message"), "1999 already has 2 rendered texts waiting; speak one, or wait until they expire"
        )
        # A spoken one leaves the queue, but its file stays for Asterisk.
        await self.command(f"gate speak 1999 {first}")
        third = await self.render()
        await self.command(f"gate speak 1999 {third}")
        reply = await self.assert_command_refused("gate render 1999 hello")
        self.assertEqual(header(reply, "message"), "1999 has had 3 texts in a short time; wait a few minutes")
        self.assertEqual(len(list(self.rendered.iterdir())), 3)


class KeepTimeTests(SpeakTestCase):
    CONSTANTS = {"SPEAK_KEEP": 1, "MAX_KEPT_PER_NODE": 1}

    def make_config(self, upstream_port: int) -> str:
        # Left by a gate that was killed, and something that isn't the gate's.
        (self.rendered / "speak-1999-0123456789abcdef.ul").write_bytes(b"old")
        (self.rendered / "someone-elses.ul").write_bytes(b"keep")
        return super().make_config(upstream_port)

    async def test_an_unspoken_text_expires_with_its_file_and_makes_room(self) -> None:
        others = [self.rendered / "someone-elses.ul"]
        self.assertEqual(list(self.rendered.iterdir()), others)
        ident = await self.render()
        await self.until(lambda: list(self.rendered.iterdir()) == others)
        await self.assert_no_such_text(f"gate speak 1999 {ident}")
        await self.render()

    async def test_a_spoken_text_is_removed_after_a_while(self) -> None:
        client, _ = await self.logged_in("writer", WRITER_SECRET)
        ident = self.rendered_id(await client.request(
            ("Action", "Command"), ("Command", "gate render 1999 hello"), ("ActionID", "r")
        ))
        reply = await client.request(("Action", "Command"), ("Command", f"gate speak 1999 {ident}"), ("ActionID", "s"))
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual(len(self.fake.played[0].files), 1)
        await self.until(lambda: list(self.rendered.iterdir()) == [self.rendered / "someone-elses.ul"])
