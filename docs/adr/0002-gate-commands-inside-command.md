# Put the gate's own commands inside `Action: Command`

Speak and play are the first things a dashboard asks of the gate itself rather than of Asterisk. We
send them as `Action: Command` with a text that starts with `gate`, not as AMI actions of their own,
and answer them in the shape of Asterisk's reply to a CLI command.

## Consequences

- A dashboard uses the code it already has for link commands, and gate commands pass through the
  same checks (mode, section on, local node) and the same log lines.
- `gate features` tells a dashboard what its login is offered, and changes nothing. A gate from before
  these commands refuses it with "Command not permitted by the gate", and an Asterisk with no gate
  in front answers "No such command", so a dashboard needs no version number.
- The AMI line limit applies: a whole `Command:` line, text included, must stay under 1000 bytes.
- Speaking is two commands. Rendering can take a minute, and only the dashboard can see when the
  node is unkeyed, so one command that did both would talk over anyone who keyed up meanwhile.
  `gate render` answers with an id, and `gate speak` plays that id at once. The price is state: the
  gate keeps rendered texts for a while, each tied to its node and login, and limits how many.
- `gate render` may take up to a minute to answer, and the session's later messages wait for it.
