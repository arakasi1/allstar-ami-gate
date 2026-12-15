# allstar-ami-gate

An AMI proxy that stands between dashboards and an AllStarLink node's Asterisk, and lets through
only the status polls and link commands the node's config allows.

## Language

### Who connects

**Dashboard**:
Any AMI client that connects to the gate instead of to Asterisk, such as a web status page.
_Avoid_: client (in docs), user

**Login**:
A name and secret the gate itself owns, with its permits and a mode. A dashboard's login is never passed on to Asterisk.
_Avoid_: account, user, manager user

**Mode**:
Whether a login is `read` (status only) or `write` (also link, disconnect, DTMF, speak and play commands).
_Avoid_: role, permission level

**Source**:
The address a dashboard connects from.
_Avoid_: peer, client IP

**Permit**:
An address or address range from which a login may be used.
_Avoid_: allow-list entry, ACL

### Sessions

**Session**:
One dashboard connection to the gate, from greeting to close, together with its upstream session.
_Avoid_: connection (when the login matters), client

**Upstream session**:
The gate's own AMI session to Asterisk, opened for one session using the gate's loopback login.
_Avoid_: backend connection, proxy connection

**Connection waiting to log in**:
A connection the gate has greeted that hasn't logged in yet, including one whose Login action is still waiting on Asterisk. At most 5 from any one source, and 50 in all, may wait at once.
_Avoid_: pending connection, unauthenticated session

**Revoked session**:
A session whose login, after a reload, no longer exists or no longer permits its source. It is aborted at once.
_Avoid_: dropped session, kicked session

### What a command may touch

**Local node**:
A node that this gate's Asterisk runs, and the only kind a command may name as the node acting.
_Avoid_: own node, home node

**Target**:
The node a link command asks a local node to connect to.
_Avoid_: destination, remote node

### What the gate plays

**Gate command**:
A command the gate carries out itself instead of passing it on: `gate features`, `gate render`, `gate speak`, `gate sounds` and `gate play`.
_Avoid_: custom command, extension

**Feature**:
Speak or play, as offered to one login: turned on, allowed to that login's mode, and able to work right now.
_Avoid_: capability, module

**Render**:
Make a short text into audio with the node's text-to-speech, for one local node and one login, without playing it.
_Avoid_: prepare, generate, synthesize

**Speak**:
Play a rendered text on its local node. Each can be spoken once. Also names the feature as a whole, render included.
_Avoid_: announce, say

**Sound**:
A saved audio file in the one configured folder, named without its extension.
_Avoid_: clip, recording, announcement

**Own RF**:
What a local node transmits itself. Speak and play are heard there and are never sent to the node's links.
_Avoid_: local audio
