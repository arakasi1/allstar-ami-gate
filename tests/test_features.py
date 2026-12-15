"""The probe: `gate features` tells a dashboard whether it may speak and play, and on which nodes."""

from __future__ import annotations

from tests.harness import VIEWER_SECRET, WRITER_SECRET, GateTestCase, header, outputs
from tests.test_speak import SpeakTestCase

SPEAK = "speak nodes=1998,1999 max_chars=300"
PLAY = "play nodes=1998,1999"


class FeaturesTestCase(SpeakTestCase):
    """A gate for two local nodes, with [speak] and [play] as a test sets them."""

    PLAY = "yes"

    def make_config(self, upstream_port: int) -> str:
        self.sounds = self.root / "sounds"
        self.sounds.mkdir(exist_ok=True)
        text = super().make_config(upstream_port).replace("local_nodes = 1999", "local_nodes = 1999, 1998")
        return f"{text}\n[play]\nenabled = {self.PLAY}\nfolder = {self.sounds}\n"

    async def features(self, user: str = "writer", secret: str = WRITER_SECRET) -> list[str]:
        """What `gate features` offers this login; nothing it does reaches Asterisk or runs a program."""
        reply, client, upstream = await self.command("gate features", user, secret)
        self.assertEqual(header(reply, "response"), "Success", reply)
        self.assertEqual(header(reply, "actionid"), "c1", reply)
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])
        self.assertEqual(self.runs(), [])
        return outputs(reply)


class BothOnTests(FeaturesTestCase):
    async def test_a_write_login_is_offered_both_with_their_nodes(self) -> None:
        self.assertEqual(await self.features(), [SPEAK, PLAY])

    async def test_a_read_login_is_offered_nothing(self) -> None:
        self.assertEqual(await self.features("viewer", VIEWER_SECRET), [])

    async def test_a_feature_that_could_not_work_is_not_offered(self) -> None:
        for path, offered in ((self.voice, [PLAY]), (self.rendered, [PLAY]), (self.sounds, [SPEAK])):
            with self.subTest(path=path.name):
                path.rename(self.root / "away")
                self.assertEqual(await self.features(), offered)
                (self.root / "away").rename(path)

    async def test_the_probe_is_not_logged(self) -> None:
        await self.features()
        await self.features("viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assertNotIn("gate features", out)
        self.assertNotIn("refused:", out)

    async def test_a_reload_changes_what_is_offered(self) -> None:
        await self.gate.reload(self.make_config(self.fake.port).replace("[play]\nenabled = yes", "[play]\nenabled = no"))
        self.assertEqual(await self.features(), [SPEAK])

    async def test_the_log_says_at_start_and_reload_whether_each_can_work(self) -> None:
        out = self.gate.output()
        for line in ("INFO: speak: ready", "INFO: play: ready"):
            await self.gate.wait_output(line)
        self.voice.rename(self.root / "away")
        self.sounds.rename(self.root / "gone")
        config = self.gate.config_path.read_text()
        await self.gate.reload(config)
        out = await self.stop_gate()
        self.assertIn(f"WARNING: speak: can't work: {self.voice} can't be read", out)
        self.assertIn("WARNING: play: can't work: the sound folder can't be read: No such file or directory", out)


class OnlyPlayTests(FeaturesTestCase):
    SPEAK = "no"

    async def test_only_play_is_offered(self) -> None:
        self.assertEqual(await self.features(), [PLAY])


class BothOffTests(FeaturesTestCase):
    SPEAK = "no"
    PLAY = "no"

    async def test_nothing_is_offered(self) -> None:
        self.assertEqual(await self.features(), [])
        self.assertNotIn("speak:", self.gate.output())


class NoSectionsTests(GateTestCase):
    async def test_a_config_from_before_the_sections_offers_nothing(self) -> None:
        client, _ = await self.logged_in("writer", WRITER_SECRET)
        reply = await client.request(("Action", "Command"), ("Command", "gate features"), ("ActionID", "f1"))
        self.assertEqual(reply, "Response: Success\r\nActionID: f1\r\nMessage: Command output follows\r\n\r\n")
