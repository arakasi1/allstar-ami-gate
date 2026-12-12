"""[node_stats]: the gate sets the node's own figures as rpt variables, as supermon-ng's updater does."""

from __future__ import annotations

import asyncio
import os
import re
import time
from collections.abc import Callable

from tests.harness import (
    TIMEOUT,
    UPSTREAM_SECRET,
    UPSTREAM_USER,
    WRITER_SECRET,
    AmiClient,
    FakeAmi,
    FakeConnection,
    FakeSystem,
    GateTestCase,
    default_config,
    header,
    run_gate_to_exit,
)

SPAN = (
    "<span style='background-color:{colour};'><b>"
    "<span style='color: black; font-weight: bold;'>{text}</span></b></span>"
)
UP = 'cpu_up="Up 8 hours, 16 minutes"'
LOAD = 'cpu_load="Load Average: 0.11, 0.13, 0.12"'
DISK = 'DISK="Disk - 7.9G 15% used, 48G remains"'
CORES = "cpu_cores=4"


def temp(text: str, colour: str) -> str:
    """The cpu_temp variable as the updater writes it."""
    return 'cpu_temp="' + SPAN.format(colour=colour, text=text) + '"'


def stats_config(
    upstream_port: int, enabled: str = "yes", interval: str | None = "0.2", extra: str = "", local_nodes: str = "1999"
) -> str:
    """The default config with local nodes and a [node_stats] section; interval None leaves it unset."""
    text = default_config(upstream_port)
    if local_nodes:
        text = text.replace("[login:viewer]", f"local_nodes = {local_nodes}\n\n[login:viewer]")
    text += f"\n[node_stats]\nenabled = {enabled}\n"
    if interval is not None:
        text += f"interval = {interval}\n"
    return text + extra


class NodeStatsTestCase(GateTestCase):
    """A gate with node stats on, reading a fake machine whose CPU package is at 45.9 C."""

    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port)

    def make_system(self) -> FakeSystem:
        system = FakeSystem()
        system.add_hwmon("coretemp", ("45900", "Package id 0"), ("52000", "Core 0"))
        return system

    async def stats_session(self) -> FakeConnection:
        """The gate's own stats session, once its first command has arrived."""
        conn = await self.fake.wait_connection(0)
        await conn.wait_commands(1)
        return conn


class NodeStatsOnTests(NodeStatsTestCase):
    async def test_the_figures_arrive_in_the_updaters_format_with_cpu_cores(self) -> None:
        conn = await self.stats_session()
        # Fahrenheit when temp_unit is unset, as the updater's TEMP_UNIT defaults.
        self.assertEqual(
            conn.commands()[0],
            f"rpt set variable 1999 {UP} {LOAD} {temp('114 F', 'lightgreen')} {DISK} {CORES}",
        )

    async def test_it_logs_in_with_the_upstream_login_and_no_events(self) -> None:
        conn = await self.stats_session()
        login = conn.messages()[0]
        self.assertEqual(header(login, "action"), "Login")
        self.assertEqual(header(login, "username"), UPSTREAM_USER)
        self.assertEqual(header(login, "events"), "off")

    async def test_the_start_is_logged_without_the_secret(self) -> None:
        await self.stats_session()
        out = await self.stop_gate()
        self.assertIn("INFO: node stats: publishing every 0.2 seconds to 1999", out)
        self.assertNotIn(UPSTREAM_SECRET, out)


class SeveralNodesTests(NodeStatsTestCase):
    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port, interval="0.3", local_nodes="1999, 1998")

    async def test_each_local_node_gets_the_figures_every_interval(self) -> None:
        conn = await self.fake.wait_connection(0)
        await conn.wait_commands(2)
        first = time.monotonic()
        commands = await conn.wait_commands(4)
        # Measured, not slept: the second round must not come early.
        self.assertGreaterEqual(time.monotonic() - first, 0.2)
        self.assertEqual([c.split()[3] for c in commands[:4]], ["1998", "1999", "1998", "1999"])
        self.assertEqual(
            commands[0].removeprefix("rpt set variable 1998"), commands[1].removeprefix("rpt set variable 1999")
        )
        self.assertEqual(len(self.fake.connections), 1)


class MissingSensorTests(NodeStatsTestCase):
    def make_system(self) -> FakeSystem:
        return FakeSystem()

    async def test_no_temperature_sensor_leaves_cpu_temp_out(self) -> None:
        conn = await self.stats_session()
        self.assertEqual(conn.commands()[0], f"rpt set variable 1999 {UP} {LOAD} {DISK} {CORES}")


class OnlyCoresTests(NodeStatsTestCase):
    def make_system(self) -> FakeSystem:
        system = FakeSystem()
        system.set_uptime("not a number\n")
        system.set_figures(load=None, disk=None)
        # A sensor reading zero or garbage is no reading.
        system.add_hwmon("coretemp", ("0", "Package id 0"), ("hot", "Core 0"))
        system.add_thermal_zone("-5000")
        return system

    async def test_each_unreadable_figure_is_left_out_not_sent_as_zero(self) -> None:
        conn = await self.stats_session()
        self.assertEqual(conn.commands()[0], f"rpt set variable 1999 {CORES}")


class NothingReadableTests(NodeStatsTestCase):
    def make_system(self) -> FakeSystem:
        system = FakeSystem()
        system.set_uptime(None)
        system.set_figures(load=None, disk=None, cores=None)
        return system

    async def test_nothing_is_sent_until_a_figure_can_be_read(self) -> None:
        await self.gate.wait_output("node stats: cannot publish: none of the figures could be read")
        conn = await self.fake.wait_connection(0)
        self.assertEqual(conn.commands(), [])
        assert self.system is not None
        self.system.set_figures(cores=2)
        await conn.wait_commands(1)
        self.assertEqual(conn.commands()[0], "rpt set variable 1999 cpu_cores=2")
        out = await self.gate.wait_output("node stats: publishing again")
        self.assertEqual(out.count("none of the figures could be read"), 1)


def cpu_temp_of(command: str) -> str | None:
    """The cpu_temp variable in one command, or None."""
    match = re.search(r'cpu_temp="[^"]*"', command)
    return match[0] if match else None


class TemperatureTestCase(NodeStatsTestCase):
    """Changes the package sensor between rounds and reads back cpu_temp."""

    async def temp_for(self, conn: FakeConnection, millidegrees: str) -> str | None:
        """cpu_temp in a round that started after the sensor read `millidegrees`."""
        assert self.system is not None
        (self.system.root / "sys/class/hwmon/hwmon0/temp1_input").write_text(f"{millidegrees}\n")
        # The round in progress may have read the old value; the one after can't have.
        commands = await conn.wait_commands(len(conn.commands()) + 2)
        return cpu_temp_of(commands[-1])


class CelsiusBandTests(TemperatureTestCase):
    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port, interval="0.05", extra="temp_unit = C\n")

    async def test_the_updaters_celsius_bands(self) -> None:
        conn = await self.stats_session()
        for millidegrees, expected in (
            ("50999", temp("50 C", "lightgreen")),
            ("51000", temp("51 C", "yellow")),
            ("60999", temp("60 C", "yellow")),
            ("61000", temp("61 C", "#fa4c2d")),
        ):
            with self.subTest(millidegrees=millidegrees):
                self.assertEqual(await self.temp_for(conn, millidegrees), expected)


class FahrenheitBandTests(TemperatureTestCase):
    def make_config(self, upstream_port: int) -> str:
        # Fahrenheit is the default, so it is left unset here.
        return stats_config(upstream_port, interval="0.05")

    async def test_converted_before_truncating_with_the_updaters_fahrenheit_bands(self) -> None:
        conn = await self.stats_session()
        # 45.9 C is 114.62 F; truncating to 45 C first would give 113.
        self.assertEqual(cpu_temp_of(conn.commands()[0]), temp("114 F", "lightgreen"))
        for millidegrees, expected in (
            ("60000", temp("140 F", "lightgreen")),
            ("60600", temp("141 F", "yellow")),
            ("70000", temp("158 F", "yellow")),
            ("70600", temp("159 F", "#fa4c2d")),
        ):
            with self.subTest(millidegrees=millidegrees):
                self.assertEqual(await self.temp_for(conn, millidegrees), expected)


def sensor_case(name: str, build: Callable[[FakeSystem], None], expected: str | None) -> type[NodeStatsTestCase]:
    """A test case named `name` whose fake machine `build` lays out, expecting cpu_temp to read `expected`."""

    class SensorCase(NodeStatsTestCase):
        def make_config(self, upstream_port: int) -> str:
            return stats_config(upstream_port, extra="temp_unit = C\n")

        def make_system(self) -> FakeSystem:
            system = FakeSystem()
            build(system)
            return system

        async def test_the_cpu_temperature_is_read_from_the_preferred_sensor(self) -> None:
            conn = await self.stats_session()
            wanted = None if expected is None else temp(expected, "lightgreen")
            self.assertEqual(cpu_temp_of(conn.commands()[0]), wanted)

    SensorCase.__name__ = SensorCase.__qualname__ = name
    return SensorCase


def _gpu_and_drives_then_zone(system: FakeSystem) -> None:
    system.add_hwmon("amdgpu", ("80000", None))
    system.add_hwmon("drivetemp", ("38000", None))
    system.add_hwmon("nvme", ("39000", "Composite"))
    system.add_thermal_zone("42000")


def _labelled_cpu_after_unlabelled(system: FakeSystem) -> None:
    system.add_hwmon("acpitz", ("30000", None))
    system.add_hwmon("nct6775", ("35000", "SYSTIN"), ("44000", "CPUTIN"))


def _known_cpu_driver_after_unlabelled(system: FakeSystem) -> None:
    system.add_hwmon("acpitz", ("30000", None))
    system.add_hwmon("cpu_thermal", ("48000", None))


def _unlabelled_before_zone(system: FakeSystem) -> None:
    system.add_hwmon("acpitz", ("39000", None))
    system.add_thermal_zone("42000")


def _only_skipped_sensors(system: FakeSystem) -> None:
    system.add_hwmon("amdgpu", ("80000", None))
    system.add_hwmon("drivetemp", ("38000", None))


GpuAndDrivesAreSkippedTests = sensor_case("GpuAndDrivesAreSkippedTests", _gpu_and_drives_then_zone, "42 C")
LabelledCpuSensorWinsTests = sensor_case("LabelledCpuSensorWinsTests", _labelled_cpu_after_unlabelled, "44 C")
KnownCpuDriverWinsTests = sensor_case("KnownCpuDriverWinsTests", _known_cpu_driver_after_unlabelled, "48 C")
UnlabelledSensorBeforeThermalZoneTests = sensor_case(
    "UnlabelledSensorBeforeThermalZoneTests", _unlabelled_before_zone, "39 C"
)
OnlySkippedSensorsTests = sensor_case("OnlySkippedSensorsTests", _only_skipped_sensors, None)


def variable_of(command: str, name: str) -> str | None:
    """One `name=...` variable in a command, quoted value included, or None."""
    match = re.search(rf'{name}=("[^"]*"|\S+)', command)
    return match[0] if match else None


class ChangingFiguresTestCase(NodeStatsTestCase):
    """A fast interval, for changing the figures between rounds."""

    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port, interval="0.05")

    async def next_round(self, conn: FakeConnection) -> str:
        """The command of a round that started after the caller's last change."""
        commands = await conn.wait_commands(len(conn.commands()) + 2)
        return commands[-1]


class UptimeWordsTests(ChangingFiguresTestCase):
    async def test_uptime_is_worded_as_uptime_p_words_it(self) -> None:
        conn = await self.stats_session()
        assert self.system is not None
        for seconds, expected in (
            ("183840.50", "Up 2 days, 3 hours, 4 minutes"),
            ("694865.00", "Up 1 week, 1 day, 1 hour, 1 minute"),
            ("42.17", "Up 0 minutes"),
            ("3605.00", "Up 1 hour, 0 minutes"),
            # procps takes an hour only when more than one is left.
            ("3600.00", "Up 60 minutes"),
            # So 366 days leaves exactly one day, which becomes 24 hours.
            ("31622400.00", "Up 1 year, 24 hours, 0 minutes"),
            ("630720000.00", "Up 2 decades, 0 minutes"),
        ):
            with self.subTest(seconds=seconds):
                self.system.set_uptime(f"{seconds} 1.00\n")
                self.assertEqual(variable_of(await self.next_round(conn), "cpu_up"), f'cpu_up="{expected}"')


GIB = 2**30
MIB = 2**20


class DiskTests(ChangingFiguresTestCase):
    async def test_disk_is_shown_as_df_h_shows_it(self) -> None:
        conn = await self.stats_session()
        assert self.system is not None
        # (used bytes, reserved bytes, bytes available to users) with 1-byte blocks.
        for used, reserved, available, expected in (
            (10 * GIB - 1, 0, 2 * GIB, "Disk - 10G 84% used, 2.0G remains"),
            (1023 * MIB + 1, 0, 4096, "Disk - 1.0G 100% used, 4.0K remains"),
            (47 * GIB + 1, GIB, 5 * GIB + 1, "Disk - 48G 91% used, 5.1G remains"),
            # Reserved blocks count in neither, as in df.
            (GIB, 5 * GIB, 3 * GIB, "Disk - 1.0G 25% used, 3.0G remains"),
            (GIB, 0, 0, "Disk - 1.0G 100% used, 0 remains"),
        ):
            with self.subTest(expected=expected):
                free = reserved + available
                self.system.set_figures(disk={"frsize": 1, "blocks": used + free, "bfree": free, "bavail": available})
                self.assertEqual(variable_of(await self.next_round(conn), "DISK"), f'DISK="{expected}"')

    async def test_load_has_two_decimals(self) -> None:
        conn = await self.stats_session()
        assert self.system is not None
        self.system.set_figures(load=[2.5, 0, 10.016])
        load = variable_of(await self.next_round(conn), "cpu_load")
        self.assertEqual(load, 'cpu_load="Load Average: 2.50, 0.00, 10.02"')



class NodeStatsOffTests(NodeStatsTestCase):
    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port, enabled="no", interval="0.05")

    async def test_off_the_fake_receives_nothing_extra(self) -> None:
        client, upstream = await self.logged_in()
        await self.sync(client, upstream)
        # Proving nothing comes needs some wait: several intervals' worth.
        await asyncio.sleep(0.3)
        await self.sync(client, upstream)
        self.assertEqual(len(self.fake.connections), 1)
        self.assertEqual(upstream.actions(), ["Login", "Ping", "Ping"])
        self.assertNotIn("node stats", await self.stop_gate())


class ClientCommandTests(NodeStatsTestCase):
    async def test_a_write_login_still_cannot_set_variables_itself(self) -> None:
        await self.stats_session()
        client, upstream = await self.logged_in("writer", WRITER_SECRET)
        reply = await client.request(
            ("Action", "Command"), ("Command", f"rpt set variable 1999 {CORES}"), ("ActionID", "c1")
        )
        self.assertEqual(header(reply, "message"), "Command not permitted by the gate", reply)
        await self.sync(client, upstream)
        self.assertEqual(upstream.actions(), ["Login", "Ping"])


class ReloadTests(NodeStatsTestCase):
    """Starts with stats off and a client logged in; every reload must leave that client alone."""

    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port, enabled="no", interval="0.05")

    def config(self, **settings: str) -> str:
        """This test's config with [node_stats] settings changed."""
        return stats_config(self.fake.port, **{"interval": "0.05", **settings})

    async def assert_client_survived(self, client: AmiClient, upstream: FakeConnection) -> None:
        """The client's session and its upstream are still open and answering."""
        await self.sync(client, upstream)
        self.assertFalse(upstream.closed.is_set())

    async def test_turned_on_by_reload_without_dropping_sessions(self) -> None:
        client, upstream = await self.logged_in()
        await self.gate.reload(self.config(enabled="yes"))
        conn = await self.fake.wait_connection(1)
        await conn.wait_commands(2)
        await self.gate.wait_output("node stats: publishing every 0.05 seconds to 1999")
        await self.assert_client_survived(client, upstream)

    async def test_turned_off_by_reload_closes_only_its_own_session(self) -> None:
        client, upstream = await self.logged_in()
        await self.gate.reload(self.config(enabled="yes"))
        conn = await self.fake.wait_connection(1)
        await conn.wait_commands(1)

        await self.gate.reload(self.config(enabled="no"))
        await asyncio.wait_for(conn.closed.wait(), 5)
        await self.gate.wait_output("INFO: node stats: off")
        await self.assert_client_survived(client, upstream)
        sent = len(conn.commands())
        # Several intervals' worth, to show nothing starts again.
        await asyncio.sleep(0.3)
        self.assertEqual(len(self.fake.connections), 2)
        self.assertEqual(len(conn.commands()), sent)

    async def test_a_new_interval_takes_effect_at_once(self) -> None:
        client, upstream = await self.logged_in()
        await self.gate.reload(self.config(enabled="yes", interval="60"))
        slow = await self.fake.wait_connection(1)
        await slow.wait_commands(1)

        await self.gate.reload(self.config(enabled="yes", interval="0.05"))
        fast = await self.fake.wait_connection(2)
        # Three rounds well inside the harness timeout: the 60-second wait is gone.
        await fast.wait_commands(3)
        await asyncio.wait_for(slow.closed.wait(), 5)
        self.assertEqual(len(slow.commands()), 1)
        await self.assert_client_survived(client, upstream)

    async def test_a_new_temperature_unit_takes_effect(self) -> None:
        client, upstream = await self.logged_in()
        await self.gate.reload(self.config(enabled="yes", extra="temp_unit = C\n"))
        celsius = await self.fake.wait_connection(1)
        await celsius.wait_commands(1)
        self.assertEqual(cpu_temp_of(celsius.commands()[0]), temp("45 C", "lightgreen"))

        await self.gate.reload(self.config(enabled="yes", extra="temp_unit = F\n"))
        fahrenheit = await self.fake.wait_connection(2)
        commands = await fahrenheit.wait_commands(1)
        self.assertEqual(cpu_temp_of(commands[0]), temp("114 F", "lightgreen"))
        await self.assert_client_survived(client, upstream)

    async def test_a_reload_that_changes_nothing_it_uses_leaves_its_session(self) -> None:
        await self.gate.reload(self.config(enabled="yes"))
        conn = await self.fake.wait_connection(0)
        sent = len(await conn.wait_commands(1))
        await self.gate.reload(self.config(enabled="yes").replace("permit = 127.0.0.0/8", "permit = 127.0.0.1"))
        await conn.wait_commands(sent + 2)
        self.assertFalse(conn.closed.is_set())
        self.assertEqual(len(self.fake.connections), 1)


class FailureTests(NodeStatsTestCase):
    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port, enabled="no", interval="0.05")

    async def start(self) -> None:
        """Turn stats on by reload, so a test can set the fake up first."""
        await self.gate.reload(stats_config(self.fake.port, interval="0.05"))

    async def test_a_dropped_session_is_reopened_and_logged_once(self) -> None:
        await self.start()
        first = await self.fake.wait_connection(0)
        await first.wait_commands(1)
        first.writer.close()
        second = await self.fake.wait_connection(1)
        await second.wait_commands(1)
        out = await self.gate.wait_output("node stats: publishing again")
        self.assertEqual(out.count("node stats: cannot publish"), 1, out)

    async def test_a_restarted_asterisk_gets_the_figures_again_without_waiting_an_interval(self) -> None:
        # rpt variables vanish when Asterisk restarts, so the gate must notice the
        # dropped session while idle, not at its next round a minute later.
        await self.gate.reload(stats_config(self.fake.port, interval="60"))
        first = await self.fake.wait_connection(0)
        await first.wait_commands(1)
        first.writer.close()
        second = await self.fake.wait_connection(1)
        await second.wait_commands(1)
        self.assertEqual(len(first.commands()), 1)

    async def test_a_refused_round_is_retried_without_waiting_an_interval(self) -> None:
        # A restarted Asterisk may take the login before app_rpt is ready for the command.
        self.fake.command_error = "No such node"
        await self.gate.reload(stats_config(self.fake.port, interval="60"))
        conn = await self.fake.wait_connection(0)
        await conn.wait_commands(1)
        self.fake.command_error = None
        await self.gate.wait_output("node stats: publishing again")
        self.assertEqual(len(self.fake.connections), 1)

    async def test_a_reload_during_the_login_closes_the_half_open_session(self) -> None:
        # Asterisk slow to send its banner: the reload cancels the login midway.
        self.fake.send_banner = False
        await self.start()
        conn = await self.fake.wait_connection(0)
        await self.gate.reload(stats_config(self.fake.port, enabled="no", interval="0.05"))
        await asyncio.wait_for(conn.closed.wait(), TIMEOUT)
        # CPython closes an abandoned writer when it is collected, so the socket
        # closes either way; the warning shows the gate didn't close it itself.
        self.assertNotIn("ResourceWarning", await self.stop_gate())

    async def test_a_publisher_that_died_restarts_on_a_reload_with_the_same_settings(self) -> None:
        assert self.system is not None
        # Load figures that aren't numbers make the round fail in an unexpected way.
        self.system.set_figures(load=["x", "y", "z"])
        await self.start()
        await self.gate.wait_output("ERROR: node stats: stopped by an unexpected error")
        self.system.set_figures(load=[0.11, 0.13, 0.12])
        await self.start()
        conn = await self.fake.wait_connection(1)
        self.assertEqual((await conn.wait_commands(1))[0].split()[:4], ["rpt", "set", "variable", "1999"])

    async def test_a_refused_upstream_login_is_retried_and_logged_once(self) -> None:
        self.fake.accept_login = False
        await self.start()
        # Three attempts, all refused.
        await self.fake.wait_connection(2)
        self.fake.accept_login = True
        out = await self.gate.wait_output("node stats: publishing again")
        self.assertEqual(self.fake.connections[-1].commands()[0].split()[:4], ["rpt", "set", "variable", "1999"])
        refused = "WARNING: node stats: cannot publish: Asterisk refused the gate's upstream login"
        self.assertEqual(out.count(refused), 1, out)
        self.assertNotIn(UPSTREAM_SECRET, out)

    async def test_an_overlong_banner_is_retried_until_asterisk_sends_a_good_one(self) -> None:
        # Past the gate's 1,000,000-byte limit on a line from Asterisk, with no line end.
        self.fake.banner = b"Asterisk Call Manager/" + b"x" * 1_100_000
        await self.start()
        await self.fake.wait_connection(1)
        self.fake.banner = FakeAmi.BANNER
        out = await self.gate.wait_output("node stats: publishing again")
        self.assertEqual(self.fake.connections[-1].commands()[0].split()[:4], ["rpt", "set", "variable", "1999"])
        self.assertEqual(out.count("node stats: cannot publish"), 1, out)
        self.assertNotIn("unexpected error", out)

    async def test_an_error_from_asterisk_is_logged_once_and_the_session_kept(self) -> None:
        self.fake.command_error = "No such node"
        await self.start()
        conn = await self.fake.wait_connection(0)
        await conn.wait_commands(3)
        self.fake.command_error = None
        await self.gate.wait_output("node stats: publishing again")
        out = self.gate.output()
        refused = 'WARNING: node stats: cannot publish: Asterisk refused rpt set variable 1999: "No such node"'
        self.assertEqual(out.count(refused), 1, out)
        self.assertEqual(len(self.fake.connections), 1)


class ConfigErrorTests(GateTestCase):
    async def assert_config_error(self, text: str, message: str) -> None:
        code, output = await run_gate_to_exit(text)
        self.assertEqual(code, 2, output)
        self.assertIn(f"config error: [node_stats] {message}", output)

    async def test_an_interval_under_30_seconds_is_refused(self) -> None:
        for value in ("29", "0", "-300", "abc", "nan", "inf"):
            with self.subTest(interval=value):
                await self.assert_config_error(
                    stats_config(self.fake.port, interval=value), "interval must be a number of seconds, at least 30"
                )

    async def test_a_bad_interval_is_refused_even_when_off(self) -> None:
        await self.assert_config_error(
            stats_config(self.fake.port, enabled="no", interval="5"),
            "interval must be a number of seconds, at least 30",
        )

    async def test_an_unknown_unit_is_refused(self) -> None:
        await self.assert_config_error(
            stats_config(self.fake.port, interval="30", extra="temp_unit = K\n"), "temp_unit must be C or F"
        )

    async def test_on_without_local_nodes_is_refused(self) -> None:
        await self.assert_config_error(
            stats_config(self.fake.port, interval="30", local_nodes=""),
            "is enabled but [general] local_nodes is missing",
        )

    async def test_an_unknown_setting_is_refused(self) -> None:
        await self.assert_config_error(stats_config(self.fake.port, extra="nodes = 1999\n"), "unknown setting: nodes")

    async def test_a_bad_reload_keeps_publishing(self) -> None:
        # The gate under this test case runs without [node_stats]; turn it on, then break it.
        await self.gate.reload(stats_config(self.fake.port, interval="30"))
        conn = await self.fake.wait_connection(0)
        await conn.wait_commands(1)
        line = await self.gate.reload(stats_config(self.fake.port, interval="5"))
        self.assertIn("reload failed", line)
        self.assertFalse(conn.closed.is_set())


class RealMachineTests(GateTestCase):
    """No fake machine: the gate reads this one, with the default interval."""

    def make_config(self, upstream_port: int) -> str:
        return stats_config(upstream_port, interval=None)

    async def test_the_real_figures_have_the_updaters_shape(self) -> None:
        conn = await self.fake.wait_connection(0)
        command = (await conn.wait_commands(1))[0]
        self.assertRegex(
            command,
            r'^rpt set variable 1999 cpu_up="Up [0-9][^"]*"'
            r' cpu_load="Load Average: [0-9]+\.[0-9]{2}, [0-9]+\.[0-9]{2}, [0-9]+\.[0-9]{2}"'
            r'( cpu_temp="<span style=\'background-color:(lightgreen|yellow|#fa4c2d);\'><b>'
            r'<span style=\'color: black; font-weight: bold;\'>[0-9]+ F</span></b></span>")?'
            r' DISK="Disk - [0-9.]+[KMGTP]? [0-9]+% used, [0-9.]+[KMGTP]? remains"'
            rf" cpu_cores={os.cpu_count()}$",
        )
        out = await self.gate.wait_output("node stats: publishing every")
        self.assertIn("node stats: publishing every 300 seconds to 1999", out)
