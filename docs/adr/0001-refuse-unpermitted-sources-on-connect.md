# Refuse unpermitted sources on connect

The gate used to greet every connection and reject a source no permit covers only at Login,
with the same "Authentication failed" reply as an unknown login or a wrong secret, so a stranger
couldn't tell which check failed. That let any host that could reach the port hold sockets open
for the full login deadline and use up the gate's file descriptors. We now close a connection
from a source that no login's permit covers as soon as it is accepted, before the greeting.

## Consequences

- A stranger learns that their address isn't permitted. On the networks the gate is meant for (a
  tailnet or a LAN) that tells them nothing they could use, and it costs them no guess at a secret.
- Within permitted sources the reply is still identical for an unknown login and a wrong secret.
- Connections that haven't logged in are also capped, so even a permitted source can't hold
  unlimited sockets open before Login.
