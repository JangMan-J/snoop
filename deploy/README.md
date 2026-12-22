# Run Watch as a user service

Run `snoop watch`, select providers, and apply, or run `snoop watch on <provider>`. Snoop installs the systemd user units and starts the recorder using the executable you launched. In proxy mode, the socket listens on `127.0.0.1:9990` by default. There is no separate service installer or second copy of the executable.

A rebuild updates the default artifact at `target/release/snoop`. It does not restart a running recorder. To launch the rebuilt recorder after in-flight requests finish, use:

```sh
systemctl --user restart snoop-watch.service
```

If the unit points to an older installation at another path, apply your selection using the intended binary first so Watch rewrites the unit. Then restart it.

The watch window defaults to 24 hours. `snoop watch` shows the active window, providers, and capture paths, and `snoop watch --json` prints a read-only snapshot. See [capture modes](../README.md) for the difference between proxy and Envoy routing.
