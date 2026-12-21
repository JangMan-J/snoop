# Connection handler design

[ProxyServer](../src/proxy.rs) owns the listening sockets and builds the shared services. A [ConnectionHandler](../src/connection_handler.rs) handles an accepted connection. It reads the initial request before deciding which component owns the next step.

| Request | Dispatch |
| --- | --- |
| Control route on the primary port | [ControlApi](../src/control_api.rs) handles daemon state and channel allocation. |
| `CONNECT` | `handle_connect` checks the destination and selects a tunnel or a TLS connection. The latter feeds requests into `serve_http_stream`. |
| Ordinary HTTP | `handle_http` routes the request and passes the parsed input to the [request pipeline](../src/pipeline.rs). |
| WebSocket upgrade | The [relay](websocket-capture.md) handles the upgraded connection and its message journal. |

## Capture and attribution

The handler keeps the received head alongside the parsed fields. Routing can normalize a target without changing the captured path. For example, a client may send a URL prefix with a single slash after the scheme. The two spellings can reach the same upstream while remaining distinguishable in the recording.

An explicit channel takes precedence over a port allocation. If neither identifies the client, the handler can look up the local peer on Linux before falling back to `default`. This channel is separate from the harness label in the request.

The [capture sink](../src/capture_sink.rs) persists completed records. The terminal viewer follows the capture log, not an in-process broadcast channel. See [the live-view decision](adr/0006-addendum-live-token-seam-removed.md) and [the pipeline interfaces](adr/0012-pipeline-seams.md).
