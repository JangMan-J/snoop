# Snoop Daemon Control API Contract

The control API is served exclusively on snoop's primary port under `/__snoop/`.
All responses return `Content-Type: application/json`.

| Method | Path | Request Body | Response Keys (Success 200) | Error Statuses & Keys |
|---|---|---|---|---|
| `GET` | `/__snoop/health` | None | `pid` (int), `port` (int), `ports` (int[]), `capture_spec` (str), `capture_facets` (object of per-facet bools, including `http_raw` and `ws_raw`), `evidence_limits` (str[], empty for `full`), `pool_size` (int), `binary` (str, daemon executable path) | N/A (primary port always handles) |
| `GET` | `/__snoop/channels` | None | `channels` (array of: `channel` (str), `port` (int), `log_dir` (str), `record_count` (int), `created_at` (str)) | N/A |
| `POST` | `/__snoop/channels` | `{"channel"?: str, "log_dir"?: str}` | `port` (int), `channel` (str), `log_dir` (str), `created_at` (str) | `503`: `error` (str="pool exhausted"), `pool_size` (int). Note: malformed JSON falls back to `{}` and returns 200 allocating an anonymous `ch_{uuid}` channel. |
| `DELETE` | `/__snoop/channels/{id}` | None | `released` (bool=true), `channel` (str), `port` (int) | `404`: `error` (str="no such channel: {id}") |
| `*` | `/__snoop/*` (unknown) | Any | N/A | `404`: `error` (str="unknown control endpoint: {method} {path}") |

## Notes for Agents

- **Additive Changes:** Agents MUST tolerate additional keys in response objects.
- **Port Isolation:** Control routes are only dispatched on the primary port. Pool ports proxy traffic and do not serve `/__snoop/`.
- **Channel Allocation:** Channel allocation is idempotent: requesting an existing `channel` returns its existing port and metadata.
- **Record Counter:** `record_count` starts at 0 upon channel creation and increments monotonically as requests tagged with `X-Snoop-Channel: {id}` are captured.
