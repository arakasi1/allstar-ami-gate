"""Read-only CLI commands dashboards poll: [status] and [rx_audio_stats]."""

from __future__ import annotations

from tests.harness import VIEWER_SECRET, WRITER_SECRET, header
from tests.test_link_commands import LinkTestCase

LOGINS = (("viewer", VIEWER_SECRET), ("writer", WRITER_SECRET))
# (as sent, as it must reach Asterisk)
STATUS_COMMANDS = (
    ("core show version", "core show version"),
    ("rpt stats 1999", "rpt stats 1999"),
    ("rpt  lstats   1999", "rpt lstats 1999"),
)
RX_AUDIO_STATS_COMMANDS = (
    ("radio tune menu-support Y", "radio tune menu-support Y"),
    ("susb  tune menu-support   Y", "susb tune menu-support Y"),
)


class PollTestCase(LinkTestCase):
    def assert_not_logged(self, out: str, *texts: str) -> None:
        """No log line names any of these commands, allowed or refused."""
        for text in texts:
            self.assertNotIn(text, out)
            self.assertNotIn(" ".join(text.split()), out)


class StatusOnTests(PollTestCase):
    ENABLED = ("status",)

    async def test_each_status_command_passes_for_any_login(self) -> None:
        for user, secret in LOGINS:
            for text, sent in STATUS_COMMANDS:
                with self.subTest(user=user, text=text):
                    await self.assert_passed(text, sent, user, secret)

    async def test_stats_for_a_node_that_is_not_local_is_refused(self) -> None:
        for text in ("rpt stats 1998", "rpt lstats 1998"):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text, "viewer", VIEWER_SECRET)
                self.assertEqual(header(reply, "message"), "1998 is not a local node")

    async def test_status_near_misses_are_refused(self) -> None:
        for text in (
            "core show version x",
            "core show versions",
            "rpt stats",
            "rpt stats 1999 1998",
            "rpt stats x1999",
            "rpt xstats 1999",
            "rpt stats 1999; core restart now",
        ):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text, "viewer", VIEWER_SECRET)
                self.assertEqual(header(reply, "message"), "Command not permitted by the gate")

    async def test_status_does_not_turn_on_rx_audio_stats(self) -> None:
        reply = await self.assert_command_refused("radio tune menu-support Y", "viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "rx_audio_stats is not enabled")

    async def test_status_commands_are_not_logged(self) -> None:
        for text, sent in STATUS_COMMANDS:
            await self.assert_passed(text, sent, "viewer", VIEWER_SECRET)
        await self.assert_command_refused("rpt stats 1998", "viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assert_not_logged(out, *(text for text, _ in STATUS_COMMANDS), "rpt stats 1998")
        self.assertNotIn("allowed:", out)
        self.assertNotIn("refused:", out)


class RxAudioStatsOnTests(PollTestCase):
    ENABLED = ("rx_audio_stats",)

    async def test_each_menu_support_y_passes_for_any_login(self) -> None:
        for user, secret in LOGINS:
            for text, sent in RX_AUDIO_STATS_COMMANDS:
                with self.subTest(user=user, text=text):
                    await self.assert_passed(text, sent, user, secret)

    async def test_menu_support_near_misses_are_refused(self) -> None:
        # The drivers act on the first character only, and lowercase y waits
        # for input, so only the exact Y passes.
        for text in (
            "radio tune menu-support y",
            "susb tune menu-support y",
            "radio tune menu-support Yfoo",
            "susb tune menu-support Y Y",
            "radio tune menu-support 0",
            "susb tune menu-support W",
            "radio tune menu-support",
            "radio tune rxnoise",
            "susb tune save",
            "radio tune menu-support Y; core restart now",
        ):
            with self.subTest(text=text):
                reply = await self.assert_command_refused(text, "viewer", VIEWER_SECRET)
                self.assertEqual(header(reply, "message"), "Command not permitted by the gate")

    async def test_near_misses_are_still_logged(self) -> None:
        # They are not polls, and a probe for another tune item is worth seeing.
        await self.assert_command_refused("radio tune menu-support y", "viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assertIn('refused: login="viewer"', out)
        self.assertIn('command="radio tune menu-support y"', out)

    async def test_rx_audio_stats_does_not_turn_on_status(self) -> None:
        reply = await self.assert_command_refused("core show version", "viewer", VIEWER_SECRET)
        self.assertEqual(header(reply, "message"), "status is not enabled")

    async def test_menu_support_y_is_not_logged(self) -> None:
        for text, sent in RX_AUDIO_STATS_COMMANDS:
            await self.assert_passed(text, sent, "writer", WRITER_SECRET)
        out = await self.stop_gate()
        self.assert_not_logged(out, *(text for text, _ in RX_AUDIO_STATS_COMMANDS))
        self.assertNotIn("allowed:", out)


class PollsOffTests(PollTestCase):
    ENABLED = ()

    async def test_each_command_is_refused_with_its_section_off(self) -> None:
        for user, secret in LOGINS:
            for (text, _), section in (
                *((c, "status") for c in STATUS_COMMANDS),
                *((c, "rx_audio_stats") for c in RX_AUDIO_STATS_COMMANDS),
            ):
                with self.subTest(user=user, text=text):
                    reply = await self.assert_command_refused(text, user, secret)
                    self.assertEqual(header(reply, "message"), f"{section} is not enabled")
                    self.assertEqual(header(reply, "output"), f"{section} is not enabled")

    async def test_refusals_with_the_sections_off_are_not_logged(self) -> None:
        # Allmon3's keepalive sends core show version every minute per node.
        for text, _ in (*STATUS_COMMANDS, *RX_AUDIO_STATS_COMMANDS):
            await self.assert_command_refused(text, "viewer", VIEWER_SECRET)
        out = await self.stop_gate()
        self.assert_not_logged(out, *(text for text, _ in (*STATUS_COMMANDS, *RX_AUDIO_STATS_COMMANDS)))
        self.assertNotIn("refused:", out)
