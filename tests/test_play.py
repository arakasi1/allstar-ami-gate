"""Saved sounds: `gate sounds` lists and `gate play` plays what [play]'s folder holds, on the node's own RF."""

from __future__ import annotations

import os
import tempfile
import unittest
from pathlib import Path

from tests.harness import VIEWER_SECRET, header, outputs
from tests.test_link_commands import LinkTestCase


class PlayTestCase(LinkTestCase):
    """A gate with [play] as a test sets it, on a sound folder of its own."""

    PLAY = "yes"

    async def asyncSetUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.sounds = self.root / "sounds"
        self.sounds.mkdir()
        for name in ("net-soon.ul", "back_home.wav"):
            (self.sounds / name).write_bytes(b"audio of " + name.encode())
        (self.root / "outside.ul").write_bytes(b"not for the air")
        await super().asyncSetUp()

    def make_config(self, upstream_port: int) -> str:
        return super().make_config(upstream_port) + f"\n[play]\nenabled = {self.PLAY}\nfolder = {self.sounds}\n"


class PlayOnTests(PlayTestCase):
    async def test_write_login_plays_a_sound_on_the_nodes_own_rf(self) -> None:
        await self.assert_passed("gate play 1999 net-soon", f"rpt localplay 1999 {self.sounds}/net-soon")

    async def test_a_symlink_is_never_played_whatever_its_siblings(self) -> None:
        # Asterisk picks among a name's extensions itself, so one link spoils the name.
        (self.sounds / "linked.ul").symlink_to(self.root / "outside.ul")
        (self.sounds / "mixed.ul").write_bytes(b"a plain file")
        (self.sounds / "mixed.gsm").symlink_to(self.root / "outside.ul")
        (self.sounds / "odd.ul").write_bytes(b"a plain file")
        (self.sounds / "odd.sln48").symlink_to(self.root / "outside.ul")
        (self.sounds / "folder.ul").mkdir()
        for name in ("linked", "mixed", "odd", "folder"):
            with self.subTest(name=name):
                reply = await self.assert_command_refused(f"gate play 1999 {name}")
                self.assertEqual(header(reply, "message"), f"no sound named {name}")
        reply, _, _ = await self.command("gate sounds 1999")
        self.assertEqual(outputs(reply), ["back_home", "net-soon"])

    async def test_a_name_also_found_in_a_subfolder_is_left_out(self) -> None:
        # Asterisk tries <folder>/<language>/<name> before <folder>/<name>, full path or not.
        (self.root / "elsewhere").mkdir()
        (self.root / "elsewhere" / "back_home.ul").write_bytes(b"not for the air")
        (self.sounds / "en").symlink_to(self.root / "elsewhere")
        (self.sounds / "es").mkdir()
        (self.sounds / "es" / "other.ul").write_bytes(b"no such name above")
        reply = await self.assert_command_refused("gate play 1999 back_home")
        self.assertEqual(header(reply, "message"), "no sound named back_home")
        reply, _, _ = await self.command("gate sounds 1999")
        self.assertEqual(outputs(reply), ["net-soon"])

    @unittest.skipIf(os.geteuid() == 0, "root can read any folder")
    async def test_a_subfolder_that_cannot_be_read_is_named(self) -> None:
        # What is in it can't be told, so nothing is played, and the log says which folder to mend.
        (self.sounds / "en").mkdir()
        (self.sounds / "en").chmod(0)
        self.addCleanup((self.sounds / "en").chmod, 0o700)
        for text in ("gate play 1999 net-soon", "gate sounds 1999"):
            reply = await self.assert_command_refused(text)
            self.assertEqual(
                header(reply, "message"), 'the folder "en" in the sound folder can\'t be read: Permission denied'
            )

    async def test_sounds_are_listed_by_name_without_asking_asterisk(self) -> None:
        (self.sounds / "net-soon.gsm").write_bytes(b"the same sound in another format")
        for name in ("notes.txt", "two words.ul", ".hidden.ul", "no-extension", "two.dots.ul"):
            (self.sounds / name).write_bytes(b"not offered")
        reply, client, upstream = await self.command("gate sounds 1999")
        self.assertEqual(
            reply,
            "Response: Success\r\nActionID: c1\r\nMessage: Command output follows\r\n"
            "Output: back_home\r\nOutput: net-soon\r\n\r\n",
        )
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])

    async def test_a_name_never_leaves_the_folder(self) -> None:
        (self.sounds / "sub").mkdir()
        (self.sounds / "sub" / "inner.ul").write_bytes(b"in a subfolder")
        for name in (
            "../outside", "..", ".", "/etc/passwd", f"{self.root}/outside", "sub/inner", "sub", "net-soon.ul",
            "net-soon&outside", "net-soon,x", "'net-soon'", '"net-soon"', "net\\-soon", "nеt-soon", "absent",
        ):
            with self.subTest(name=name):
                reply = await self.assert_command_refused(f"gate play 1999 {name}")
                self.assertIn("no s", header(reply, "message") or "")

    async def test_only_a_write_login_on_a_local_node(self) -> None:
        for text in ("gate play 1999 net-soon", "gate sounds 1999"):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text, "viewer", VIEWER_SECRET)
                self.assertEqual(header(reply, "message"), "login is read-only")
        for text in ("gate play 1998 net-soon", "gate sounds 1998"):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text)
                self.assertEqual(header(reply, "message"), "1998 is not a local node")

    async def test_near_misses_and_asterisks_own_playback_stay_refused(self) -> None:
        for text in (
            "gate", "gate play", "gate play 1999", "gate play 1999 net-soon again", "gate sounds", "gate sounds 1999 x",
            "gate play 1999 net-soon; core restart now", "GATE PLAY 1999 net-soon", "gate playback 1999 net-soon",
            "rpt playback 1999 net-soon", f"rpt playback 1999 {self.sounds}/net-soon",
            "rpt localplay 1999 net-soon", f"rpt localplay 1999 {self.sounds}/net-soon",
        ):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text)
                self.assertEqual(header(reply, "message"), "Command not permitted by the gate")

    async def test_play_and_sounds_are_logged_allowed_and_refused(self) -> None:
        await self.assert_passed("gate play  1999 net-soon", f"rpt localplay 1999 {self.sounds}/net-soon")
        await self.command("gate sounds 1999")
        await self.assert_command_refused("gate play 1999 ../outside")
        await self.assert_command_refused("gate sounds 1999", "viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        writer, viewer = 'login="writer" source=127.0.0.1', 'login="viewer" source=127.0.0.1'
        self.assertIn(f'INFO: allowed: {writer} command="gate play 1999 net-soon" reason="play"', out)
        self.assertIn(f'INFO: allowed: {writer} command="gate sounds 1999" reason="play"', out)
        self.assertIn(
            f'WARNING: refused: {writer} action="Command" command="gate play 1999 ../outside" reason="no such sound"', out
        )
        self.assertIn(
            f'WARNING: refused: {viewer} action="Command" command="gate sounds 1999" reason="login is read-only"', out
        )

    async def test_a_folder_that_cannot_be_read_is_said_so(self) -> None:
        self.sounds.rename(self.root / "moved")
        for text in ("gate play 1999 net-soon", "gate sounds 1999"):
            reply = await self.assert_command_refused(text)
            self.assertEqual(header(reply, "message"), "the sound folder can't be read: No such file or directory")


class PlayOffTests(PlayTestCase):
    PLAY = "no"

    async def test_play_and_sounds_are_refused(self) -> None:
        for text in ("gate play 1999 net-soon", "gate sounds 1999"):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text)
                self.assertEqual(header(reply, "message"), "play is not enabled")
                self.assertEqual(header(reply, "output"), "play is not enabled")
