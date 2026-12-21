# Replay a user-supplied capture

```sh
cargo run -- stub --listen 127.0.0.1:18400 --cassette /path/to/capture.jsonl
```

The server indexes exchanges by method, raw path, and request model; decodes request content encoding for matching; replays raw response entities and recorded WS journal payloads. `--only` scopes fault knobs by path glob. Supported knobs include response `--encode`, `--status` with `--body`, `--truncate-after`, `--drop-terminator`, repeatable `--header name=value`, `--ws-close`, `--ws-eof`, `--delay` and `--speed`. Unknown HTTP requests return 404. The stub does not validate request schemas or invent provider responses.
