# deploy/ — running snoop watch as a service

The systemd user socket listens on `127.0.0.1:9990`. The first connection starts the service. The installer sets proxy variables in the user session.

| File | What |
|---|---|
| `systemd/snoop-watch.socket` | Listening socket; the daemon starts on first connection |
| `systemd/snoop-watch.service` | `snoop watch serve`; SIGTERM so open WebSocket turns flush; scrubs the routing env from itself |
| `install-watch.sh` | Installs both units and the session environment, enables the socket |

Prereqs: release binary at `~/.local/bin/snoop` (`scripts/gate.sh`) and
`~/.snoop/` CA and hook (created by network capture or `snoop watch`).
The watch window defaults to 24 hours. `snoop watch` shows the active window, providers, and capture paths live. For scripts, `snoop watch --json` prints a read-only snapshot. See [capture modes](../README.md) for the difference between proxy and Envoy routing.
