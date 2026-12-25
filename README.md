# allstar-ami-gate

> **Moved.** The gate is now developed in
> [ASL Repeater Manager's repo, under `gate/`](https://github.com/arakasi1/asl-repeater-manager/tree/main/gate).
> It is still a program of its own, with the same name and config. This repo is archived: please open
> issues [there](https://github.com/arakasi1/asl-repeater-manager/issues).

A per-node AMI filtering proxy for AllStarLink 3. It lets a dashboard link and unlink a node
without the AMI `command` class reaching anything else. It is a filter, plus two optional jobs of
its own: it can set the node's CPU temperature, load, uptime and disk use as the rpt variables
dashboards show, so the node needs no separate updater script; and it can speak a short text or
play a saved sound on the node's own RF when a dashboard asks.

## The problem

Dashboards such as [ASL Repeater Manager](https://github.com/arakasi1/asl-repeater-manager) and
Allmon3 talk to a node through Asterisk's Manager Interface
(AMI). Watching a node needs little: `RptStatus` and `RptLocalNodes` plus events. Telling the
node to link is different. app_rpt has no AMI action for linking; it registers only
`RptStatus` and `RptLocalNodes`. A dashboard therefore links by sending a CLI command:

```
Action: Command
Command: rpt cmd 1999 ilink 3 1998
```

That needs `write = command` in `manager.conf`, and `write = command` runs **any** CLI command:
`core restart now`, `module unload`, dialplan changes, everything. `manager.conf` can't narrow
it to one command. Anyone who gets that login, or a foothold on the machine that holds it, owns
the node.

## What the gate does

The gate sits where dashboards expect Asterisk: on the node's own address, port 5038. It holds
the node's only command-capable AMI login, on loopback, where nothing else can reach it.
Dashboards log in to the gate with logins that exist only in the gate's config. For each
dashboard session the gate opens its own session to Asterisk with its upstream login. A
dashboard's login is never forwarded, and the upstream secret never leaves the gate.

Every message is parsed and checked; only what passes is re-sent to Asterisk. Asterisk's
replies and events come back unchanged.

| Request | Allowed when |
|---|---|
| `Ping`, `Logoff`, `Events`, `RptStatus`, `RptLocalNodes` | any logged-in login |
| `Command: core show uptime` and `core show uptime seconds` | `[uptime]` is on (any login) |
| `Command: core show version`, `rpt stats <node>`, `rpt lstats <node>` | `[status]` is on (any login) |
| `Command: radio tune menu-support Y`, `susb tune menu-support Y` (RX audio levels) | `[rx_audio_stats]` is on (any login) |
| `Command: rpt cmd <node> ilink <code> <target>`, codes 3, 13, 2, 12, 8, 18, 1, 11 | write login, that code's section is on, `<target>` is in its `targets` and not in its `exclude` |
| `Command: rpt cmd <node> ilink 6` (disconnect all) | write login, `[disconnect_all]` is on |
| `Command: rpt fun <node> <digits>` (DTMF: 0–9 `*` `#` A–D, at most 32) | write login, `[dtmf]` is on |
| `Command: gate render <node> <text>`, `gate speak <node> <id>` | write login, `[speak]` is on |
| `Command: gate sounds <node>`, `gate play <node> <name>` | write login, `[play]` is on |
| `Command: gate features` (what this login may use of the two rows above) | any logged-in login |
| anything else: other actions, other CLI commands | never |

`<node>` must be one of the config's `local_nodes`. A read login is refused every link,
disconnect, DTMF, speak and play command, even one that is turned on; it may run only the
read-only commands of `[uptime]`, `[status]` and `[rx_audio_stats]`, and `gate features`. Every
action is off until the config turns it on.

A refusal is an ordinary AMI error (`Response: Error` with a `Message:` saying why, and the
request's `ActionID`), so dashboards handle it as they would any failed command. A refused
`Command` also repeats the reason in an `Output:` line, as Asterisk 20 does for a CLI command
that fails; Allmon3 reads only that line.

The gate also refuses a CR or LF inside a header value, a repeated `Action` or `Command`
header, and oversized messages. Header names match without regard to case. Runs of whitespace
in a command collapse to one space before matching, and only that collapsed text is sent to
Asterisk, so what was checked is exactly what runs.

The gate has no TLS. Run it on a private network or a tailnet, which carries the encryption.

## Node stats

Dashboards that read `RptStatus` (Supermon, supermon-ng and others) show a node's CPU
temperature, load, uptime and disk use from rpt variables (`cpu_temp`, `cpu_load`, `cpu_up`,
`DISK`).
On a stock node, an updater script sets them, and that script needs a command-capable AMI login
of its own. With `[node_stats]` on (it is off by default), the gate sets them itself, every
`interval` seconds, on each of its `local_nodes`:

```
rpt set variable 1999 cpu_up="Up 8 hours, 16 minutes" cpu_load="Load Average: 0.11, 0.13, 0.12" cpu_temp="<span style='background-color:lightgreen;'><b><span style='color: black; font-weight: bold;'>114 F</span></b></span>" DISK="Disk - 7.9G 15% used, 48G remains" cpu_cores=4
```

- The format is supermon-ng's node status updater's, so dashboards show it unchanged. Turn the
  section on instead of that updater, not beside it.
- `cpu_cores` is extra: the number of logical CPUs (CPU threads), so a reader can judge load per
  CPU. Readers that don't know it ignore it.
- The figures come from the standard library only: `/proc/uptime`, the load average,
  `os.statvfs("/")` (shown as `df -h` would), and the CPU's sensor in `/sys/class/hwmon` or
  `/sys/class/thermal` (GPU and drive sensors are never read). `temp_unit` picks F (the
  default, as in the updater) or C.
- A figure the gate can't read, such as a temperature on a machine with no sensor, is left out
  of the command rather than sent as zero. If only the logical CPU count can be read, the
  command carries `cpu_cores` alone; if nothing at all can be read, nothing is sent.
- The gate sends them over a session of its own to Asterisk, with the upstream login, separate
  from every dashboard's. If Asterisk is down or refuses, the gate retries, first after a
  second and then less often, up to once per interval. Asterisk forgets rpt variables when it
  restarts, so the gate notices the dropped session at once and sets them again as soon as
  Asterisk is back. It logs when it starts, when it stops, and when publishing fails or
  recovers, not every round. A gate that starts before Asterisk logs one failure and then the
  recovery.
- Dashboards still can't send `rpt set variable` themselves: it isn't a command the filter
  passes.

## Speak and play

With `[speak]` or `[play]` on (both are off by default), a write login can have the node announce
something. The `gate ...` commands are the gate's own: it never passes them to Asterisk, but carries
them out and sends `rpt localplay <node> <file>`. That plays on the **node's own RF only**; nothing goes
to its links. `rpt localplay` and `rpt playback` themselves stay refused.

| Command | What it does |
|---|---|
| `gate features` | Lists what this login may use. Changes nothing, and isn't logged. |
| `gate render <node> <text>` | Renders the text with the node's text-to-speech and answers with an id. Plays nothing. |
| `gate speak <node> <id>` | Plays a rendered text, at once. |
| `gate sounds <node>` | Lists the sounds in `[play]`'s `folder`, one `Output:` line each. |
| `gate play <node> <name>` | Plays one of them, named without its extension. |

```
Action: Command
Command: gate features
ActionID: 1

Response: Success
ActionID: 1
Message: Command output follows
Output: speak nodes=1999 max_chars=300
Output: play nodes=1999
```

A line is there only if the section is on, the login is a write login, and it could work right now
(the programs, the voice and the folder are there). No lines means nothing is offered. A gate from
before these commands refuses `gate features` like any other unknown command.

Speaking takes two steps because rendering can take a minute, and the gate doesn't wait for a pause
on the air. app_rpt plays an announcement over whoever is talking unless the node has `holdofftelem`
set. So render first, wait until the node is unkeyed, then speak (or play a sound):

```
Action: Command
Command: gate render 1999 The net starts in 2 minutes.
ActionID: 2

Response: Success
ActionID: 2
Message: Command output follows
Output: id=3f9c01d27ab4e856 seconds=2.4 expires=600

Action: Command
Command: gate speak 1999 3f9c01d27ab4e856
ActionID: 3
```

`seconds` is how long the text takes to say, and `expires` how many seconds the id stays good.

- **The text** may hold letters (accented ones too), digits 0-9, spaces, and
  `. , ; : ! ? ' " ( ) - / & % + # @ $ ° – — ‘ ’ “ ” …`, up to `max_chars`. Anything else is refused,
  which keeps out whatever a speech program could read as markup. It reaches the program on its
  standard input, never on a command line, and no shell is involved.
- **Rendering** is limited to 60 seconds, and to 60 seconds of speech. The reply comes only once the
  text is rendered, so a dashboard should wait that long for it. Until then the gate answers nothing
  else on that connection; use a second one if you poll. A text whose dashboard has gone by then is
  thrown away.
- **An id** can be spoken once, on the node it was rendered for, by the login that had it rendered,
  from any of that login's sessions. It is random, kept only in the gate's memory, and expires
  after 10 minutes. Any other id gets the same refusal, whatever is wrong with it.
- Each node renders one text at a time, and a second is refused rather than queued. At most 5
  texts may wait to be spoken on a node, and at most 20 files are kept for it. A file is removed 10
  minutes after it was rendered or spoken, and when the gate stops.
- **Sounds** are the regular files directly in the folder, with a name of letters, digits, `_` and `-`
  and an extension of `ul`, `ulaw`, `al`, `alaw`, `gsm`, `g722`, `sln`, `sln16` or `wav`. A name with a
  symbolic link under any extension, or also found in a subfolder, is left out: Asterisk picks the
  file itself, follows links, and tries a subfolder named for the language first. With a subfolder the
  gate can't read, nothing is played.
  A `.wav` must be 8 kHz, 16-bit, mono; Asterisk plays no other kind under that name.
- "Success" means Asterisk took the command. app_rpt doesn't say whether the sound was played.

### Set up speak

1. Install version 3.0 or later of AllStarLink's text-to-speech package: `sudo apt install asl3-tts`. It
   brings the speech engine, `sox` and a voice. `apt-cache policy asl3-tts` shows which version apt has; if
   that is still 2.0, get 3.0 from [its releases](https://github.com/AllStarLink/asl3-tts/releases), or see
   [With asl3-tts 2.0](#with-asl3-tts-20).
2. If the gate was installed before this feature, install the current `allstar-ami-gate.service` again
   (see [Install](#install)), then `sudo systemctl daemon-reload` and
   `sudo systemctl restart allstar-ami-gate`. Its `RuntimeDirectory=` line makes
   `/run/allstar-ami-gate`. The unit gives the gate a read-only view of the system and a `/tmp` of its
   own, so this is the one folder the gate can write that Asterisk can read.
3. Set `enabled = yes` in `[speak]` and reload. The journal should say `speak: ready`; if it says
   `speak: can't work:`, the rest of the line names what is missing.
4. Check that Asterisk's user can read the folder: `sudo -u asterisk ls /run/allstar-ami-gate`.
5. Render and speak a test text. If the program fails, the journal has the last line it printed.
   Keep the connection open until each answer comes: if the sending side closes first (`nc -N` does
   that), the gate takes the dashboard for gone and throws the text away.

If memory runs out while a text is rendered, the kernel kills the text-to-speech program first, and
`OOMPolicy=continue` in the unit keeps the gate running. Only that text is lost.

The program runs under the unit's limits too (no memory that is both writable and executable, only
ordinary system calls). asl3-tts 3.0-5 works under them: on a Dell Wyse 3040, a short sentence renders in
about 8 seconds and 300 characters in about 18, with about 340 MB of memory.

`asl-tts` itself won't do as the `command`: it writes to a file, not to its standard output. The default
runs the same engine. `ORT_DISABLE_TELEMETRY=1` in it keeps the engine's library, onnxruntime, from
collecting usage data for Microsoft.

**Another voice:** install it with `asl-tts-voice`, then name its file in `command`. For example, after
`sudo asl-tts-voice install en_US-amy-low`:

```ini
command = /usr/bin/env ORT_DISABLE_TELEMETRY=1 PYTHONPATH=/usr/lib/asl3-tts/python /usr/bin/python3 -m piper_tts --model /var/lib/piper-tts/en_US-amy-low.onnx --output_file -
```

#### With asl3-tts 2.0

It has a `piper` program and another voice, so set `command` in `[speak]`, and take the line out again
when you upgrade to 3.0:

```ini
command = /usr/bin/piper --model /var/lib/piper-tts/en_US-amy-low.onnx --output_file -
```

### Set up play

```bash
sudo install -d -m 755 -o root -g root /usr/local/share/allstar-ami-gate/sounds
sudo install -m 644 net-soon.ul /usr/local/share/allstar-ami-gate/sounds/
```

Set `enabled = yes` in `[play]` and reload; the journal should say `play: ready`. Keep the folder
owned by root: whoever can write in it decides what goes on the air. It can't be under `/home`,
`/root` or `/tmp`, which the unit hides from the gate. New files need no reload.

## Requirements

- An AllStarLink 3 node (Asterisk with app_rpt).
- Python 3.11 or later, standard library only. The tests pass on 3.11, 3.12 and 3.13, which
  covers Debian 12 and 13. There is nothing to `pip install`.
- systemd, for the included unit.
- For `[speak]` only: `asl3-tts` 3.0 or later, or another text-to-speech program, and `sox`.

## Install

From a copy of this repository on the node:

```bash
# The program
sudo install -m 755 allstar_ami_gate.py /usr/local/bin/allstar-ami-gate

# An unprivileged user to run it
sudo useradd --system --user-group --no-create-home --shell /usr/sbin/nologin allstar-ami-gate

# The config: readable by that user, no one else
sudo install -d -m 750 -o root -g allstar-ami-gate /etc/allstar-ami-gate
sudo install -m 640 -o root -g allstar-ami-gate gate.conf.example /etc/allstar-ami-gate/gate.conf

# The service
sudo install -m 644 allstar-ami-gate.service /etc/systemd/system/
sudo systemctl daemon-reload
```

Then edit the config, move Asterisk's AMI to loopback, add the upstream login (both below),
and start the gate:

```bash
sudo systemctl enable --now allstar-ami-gate
journalctl -u allstar-ami-gate
```

The journal should show `listening on <address>:5038`.

The unit runs the gate as `allstar-ami-gate` with no capabilities and a read-only view of the
system, restarts it if it fails, and sends SIGHUP on `systemctl reload`. At boot the node's
tailnet address may not exist yet. The gate then exits 1 because it can't listen, and systemd
retries every 5 seconds until it can. A bad config exits 2 and is not retried: fix the file and
start the gate again.

## Configure

`gate.conf.example` is the guide. Every section and setting has a comment saying what it does
and when to turn it on. As shipped, everything is off: dashboards can log in and poll, and
every command is refused.

In short:

- `[general]`: where the gate listens (`listen`, `port`), how it reaches Asterisk
  (`upstream_host`, `upstream_port`, `upstream_username`, `upstream_secret`), the node or nodes
  it serves (`local_nodes`), and two named groups of nodes, `club` and `outside`.
- `[login:NAME]`: one per dashboard or person, with `secret`, `permit` (the addresses or
  networks it may connect from) and `mode` (`read` or `write`).
- One section per action: `connect`, `connect_permanent`, `monitor`, `monitor_permanent`,
  `local_monitor`, `disconnect`, `disconnect_all`, `dtmf`, `uptime`, `status`,
  `rx_audio_stats`, `speak`, `play`. Each has `enabled` (`yes` or `no`). The link sections also take `targets`:
  `any`, `club`, `outside` and node numbers, in any mix; and `exclude`, the same but `any`,
  which wins over `targets`.
- `[node_stats]`: `enabled`, `interval` (seconds, at least 30; 300 if unset) and `temp_unit`
  (`F` or `C`; `F` if unset). See [Node stats](#node-stats).
- `[speak]` also takes `max_chars`, `command`, `sox` and `folder`; `[play]` takes `folder`. See
  [Speak and play](#speak-and-play).

Every setting that takes node numbers takes them as ASL writes them: no leading zero, at most
seven digits. A `permit` can't name an IPv6 interface (`fe80::1%eth0`), because the gate
compares addresses only.

A connection from an address that no login's `permit` covers is closed as soon as the gate
accepts it, before the greeting, so a dashboard set up from the wrong address sees its
connection drop at once. At most 5 connections from any one address, and 50 in all, may wait
to log in at once; past either limit, a new connection is closed the same way until one of them
logs in, closes, or reaches the 30-second limit for logging in. Neither the check nor the limits
are settings.

Put every comment on a line of its own. The gate refuses a `; comment` after a secret, because
a secret could itself contain ` ;` and would otherwise be cut short without a word.

**`targets = any`** admits any node number: no leading zero, at most seven digits. It is for a
node that other nodes ask to link out to other nets, such as a hub node. Pair it with `exclude`
for the nodes it must never touch (`targets = any`, `exclude = club`). The gate checks only the
number, never who dialed a link: with `any` in `[disconnect]`, a write login can drop any link
that isn't excluded, a listener's or an app user's included. `exclude` doesn't reach
`[disconnect_all]` (`ilink 6`), which drops every link, excluded or not. Anything finer, such as
"drop only links this node dialed", is for the program that sends the command.

**DTMF is the exception to the target checks.** `rpt fun` reaches the node's whole function
table, including ilink to any node, and the gate can't check a target hidden in the digits.
Turning `[dtmf]` on trusts every write login with every function the node has.

Replace every `CHANGE-ME` secret before starting the gate. The example is public, so the gate
refuses any secret that still starts with `CHANGE-ME`: it exits 2 at start, and a reload keeps
the old config. The error names the setting, never the secret.

## Move Asterisk's AMI to loopback

The gate listens on the node's own address, port 5038; Asterisk's AMI moves to
127.0.0.1:5038. The two don't collide because they bind different addresses. In
`/etc/asterisk/manager.conf`:

```ini
[general]
enabled = yes
port = 5038
bindaddr = 127.0.0.1
```

Set the gate's `listen` to the node's address (its tailnet address, say) and `port` to 5038.
Programs on the node itself that reach the AMI at 127.0.0.1 keep working; one set to the node's
other address must move to 127.0.0.1.

## The upstream AMI login

Two things about `manager.conf` on a stock ASL3 node, before you add a login that can run
anything:

- **Every user on the node can read it** (mode 0644, owner `asterisk`). Anyone with a shell
  account could read the gate's secret and reach the AMI on loopback. To close that, run
  `sudo chmod 640 /etc/asterisk/manager.conf`; Asterisk, the owner, can still read it. AllScan
  runs as `www-data` and reads its AMI login from this file unless AllScan's Cfgs tab sets one,
  so set it there first.
- **AllScan uses the first login in the file that has a secret.** Add the gate's login after
  the ones already there, or AllScan runs on it.

Add one login to `manager.conf` for the gate, after the existing ones. Its name and secret go
in the gate's `upstream_username` and `upstream_secret`:

```ini
[allstar-ami-gate]
secret = <a long random secret>
deny = 0.0.0.0/0.0.0.0
permit = 127.0.0.1/255.255.255.255
read = call
write = command
```

- `write = command` lets the gate send the commands it has approved, and set node stats. This
  is the class that runs anything, which is why only the gate holds it, and only on loopback.
- `RptStatus`, `RptLocalNodes`, `Ping`, `Events` and `Logoff` need no class.
- `read = call` is enough for Allmon3's and ASL Repeater Manager's node cards (links and keyed state) and
  for app_rpt's key events (`RPT_RXKEYED`, `RPT_TXKEYED`, `RPT_ETXKEYED`). If a dashboard
  behind the gate misses events, add the class it needs. The gate passes every event Asterisk
  sends to every logged-in dashboard, read logins included, so add only what a dashboard needs.

Load the change with `sudo asterisk -rx "manager reload"`. It rereads `manager.conf` and moves
the listener to 127.0.0.1 without a restart. Check with `sudo ss -ltnp | grep 5038`; if
Asterisk isn't on 127.0.0.1, restart it. Then start or restart the gate.

**Then restart Asterisk** (`sudo systemctl restart asterisk`, at a quiet moment: the node drops
its links for a moment). `manager reload` keeps open sessions, so dashboards that were
connected before the move stay connected straight to Asterisk, bypassing the gate with
whatever classes their old logins have, until they reconnect. Check with
`sudo asterisk -rx "manager show connected"`: once every dashboard goes through the gate, every
session in that list comes from 127.0.0.1, either the gate's login or the node's own programs.

Point each dashboard at the node's address, port 5038, with its gate login.

## Reload

`sudo systemctl reload allstar-ami-gate` sends SIGHUP, and the gate rereads its config. It keeps
every session the new config still permits:

- Open sessions follow the new rules from their next action. A login whose `mode` changed gets
  the new mode.
- A login that was removed, was given a new secret, or whose `permit` no longer covers the
  session's address loses that session, and its session to Asterisk, as soon as the reload
  lands. The gate resets the dashboard's connection, so it gets nothing more, not even events
  already on their way to it. Changing a secret is how to lock out a leaked one.
- A change to `listen` or `port` needs a restart (`systemctl restart`). The gate logs a
  warning and applies the rest of the file.
- A change to the `upstream_*` settings reaches new sessions only.
- `[node_stats]` turned on or off, or a new `interval` or `temp_unit`, applies at once:
  the gate reopens its own stats session (or closes it) and publishes straight away. A change
  to `local_nodes` or the `upstream_*` settings does the same for node stats. Dashboard
  sessions are not touched.
- A text still being rendered is thrown away if the new config turns `[speak]` off or no longer
  lets its login use it. One already waiting can't be spoken while that is so.
- If the new file is bad, the gate keeps the old config and logs why.

Going back to an older gate? Take out any section it doesn't know first, such as `[speak]`: it
refuses a config with an unknown section and won't start.

`systemctl reload` reports success either way. Check the journal for `reloaded:` or
`reload failed`.

SIGHUP that arrives while the gate is still starting is ignored, so an early reload can't stop
it.

## Logging

The gate logs to stderr, one line per event in the form `LEVEL: message`; under systemd it lands
in the journal (`journalctl -u allstar-ami-gate`). It logs every login, every reload, and every
command it allows or refuses except polls: `RptStatus`, `Ping`, `gate features`, and the commands of
`[uptime]`, `[status]` and `[rx_audio_stats]` are not logged, whether allowed or refused. Secrets
never are. A `gate render` is logged once the text is rendered, with the id it got, and a
`gate speak` with the text that was played.
Client text is quoted, so it can't forge other fields.

Connections closed before the greeting are counted rather than logged one by one. The first
from each address in a minute gets a `connection refused:` line at once; when the minute ends,
one `connections refused` line gives the counts per reason and the five addresses refused most.
An accept that fails because the gate is out of file descriptors is counted the same way, with
no address.

```
INFO: listening on 192.0.2.10:5038
INFO: login accepted: login="operator" source=192.0.2.21 mode=write
INFO: allowed: login="operator" source=192.0.2.21 command="rpt cmd 1999 ilink 3 1998" reason="connect"
WARNING: refused: login="operator" source=192.0.2.21 action="Command" command="rpt cmd 1999 ilink 3 1995" reason="1995 is not in connect targets"
WARNING: refused: login="operator" source=192.0.2.21 action="Command" command="core restart now" reason="Command not permitted by the gate"
WARNING: refused: login="viewer" source=192.0.2.20 action="Command" command="rpt cmd 1999 ilink 3 1998" reason="login is read-only"
INFO: allowed: login="operator" source=192.0.2.21 command="gate render 1999 The net starts in 2 minutes." reason="speak" id="3f9c01d27ab4e856"
INFO: allowed: login="operator" source=192.0.2.21 command="gate speak 1999 3f9c01d27ab4e856" reason="speak" text="The net starts in 2 minutes."
WARNING: refused: login="operator" source=192.0.2.21 action="Command" command="gate play 1999 ../x" reason="no such sound"
ERROR: speak: the text-to-speech program failed: exit=1 said="cannot load the voice"
INFO: speak: ready
WARNING: play: can't work: the sound folder can't be read: No such file or directory
WARNING: login refused: login="viewer" source=192.0.2.20 reason=wrong secret
WARNING: connection refused: source=198.51.100.7 reason="source not permitted"
WARNING: connections refused in the last 60 s: count=12 reasons="source not permitted: 12" sources="198.51.100.7: 12"
ERROR: reload failed, keeping the old config: config error: [login:viewer] unknown setting: bogus
INFO: reloaded: /etc/allstar-ami-gate/gate.conf
INFO: node stats: publishing every 300 seconds to 1999
WARNING: node stats: cannot publish: Asterisk refused the gate's upstream login; retrying
INFO: node stats: publishing again
INFO: node stats: off
```

If a dashboard misbehaves behind the gate, its `refused:` lines show what it asked for.

Some refusals are routine:

- ASL Repeater Manager's "Disconnect first" is a disconnect all (`ilink 6`) before the new link.
  With `[disconnect_all]` off, the gate refuses it, and the dashboard stops there: it shows the
  refusal, doesn't make the new link, and the old links stay up. A dashboard that ignores the
  refusal adds the new link beside the old ones.
- Allmon3 1.11 shows a refused command's reason under a green "Command Successful". The banner
  is Allmon3's: it is green whenever Allmon3's backend answers.

Exit codes: 2 for a bad config at start, 1 if the gate can't listen, 0 after a clean stop.

## Testing

```bash
python3 -m unittest
```

The tests need no node and no network. Each starts a real gate process in front of a fake
Asterisk AMI on loopback, connects as a dashboard would, and checks only what the dashboard got
back and what reached the fake. A few tests connect from other loopback addresses (127.0.0.2
and up) as other sources; they skip themselves where a second loopback address can't be used.
The speech tests put small stand-ins for the text-to-speech program and sox in the config.

Never point the gate or the tests at a live node while developing; use a throwaway one.

## License

MIT. See [LICENSE](LICENSE).
