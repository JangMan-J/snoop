# WebSocket capture

## Capture policy

The `ws-raw` target preserves exact payload bytes, including secrets inside those payloads, in a session journal. Headers remain subject to existing redaction. The journal contains no handshake header copies. Derived `WS` records keep the body-redaction policy.

## Raw messages are on by default

The default `full` profile enables `ws-raw` (and `http-raw`). No flag is needed:

```sh
snoop run codex exec "reply with the single word pong"
```

`redacted`, `shape`, and `minimal` do not enable it. Add it explicitly, for example `shape,ws-raw`. Use `ws-raw` alone for raw messages without the usual derived body capture. A leading preset can precede a comma-separated target list.

Confirm the active daemon uses the requested capture specification before a measurement: `GET /__snoop/health` reports `capture_facets.ws_raw` and lists `evidence_limits` for any reduced profile. Treat raw artifacts as unredacted content. Do not publish them as sanitized captures.

## Artifact contract

A successful upgrade has an `exchange_id`. This UUID is also the raw journal's `session_id`.

The journal resides beside the capture sidecars:

```text
sidecars/<handshake exchange_id>.ws.jsonl
sidecars/<sha256>.ws-payload
sidecars/<sha256>.ws-frame-tail
```

The handshake has a `websocket-raw` flag when transport flags are enabled. The journal filename remains discoverable through `exchange_id` when the transport facet is off.

Each complete message produces one JSONL entry:

| Field | Meaning |
|---|---|
| `schema_version` | `snoop.ws-message.v1` |
| `session_id` | Handshake exchange UUID, independent of retained headers |
| `sequence` | Zero-based append order across messages and lifecycle entries |
| `direction` | `client` or `server` |
| `opcode` | 1 text, 2 binary, 8 close, 9 ping, 10 pong |
| `timestamp` | UTC time at message capture |
| `offset_us` | Monotonic offset from handshake processing start |
| `payload.path` | Exact payload sidecar path |
| `payload.digest.len` | Original payload length in bytes |
| `payload.digest.sha256` | SHA-256 of those exact bytes |

Identical payloads share a content-addressed blob. Separate entries retain their individual direction, opcode, sequence, and timestamp. Thus, identical UTF-8 text and binary payloads remain distinguishable.

Payload blobs precede their journal entries. Each entry is appended and flushed before the relay forwards that read's bytes. Completed entries remain readable while the connection stays open. File flush does not guarantee survival through power loss.

Entries describe bytes observed at ingress, not proof of delivery to the other peer. A later write failure or capture limit can prevent forwarding.

### Incomplete evidence and session end

The journal is a stream of typed records, not exclusively complete messages. Readers must select entries by `schema_version` before counting messages.

An interrupted assembly emits `snoop.ws-incomplete.v1` with the same session and sequence fields. Its timestamp describes finalization, not initial fragment arrival.

- `direction` identifies the input stream.
- `opcode` identifies the fragmented message when known, or the first retained frame's opcode. It can be null.
- `payload_prefix` references the decoded payload from complete fragments already assembled.
- `frame_tail` references retained, unparsed frame bytes. These include any header and mask, plus incomplete payload or rejected-frame bytes.

The prefix and frame tail are different representations. They must not be concatenated as though both were decoded payload bytes. A limit can restrict the retained prefix.

A final `snoop.ws-session-end.v1` entry records `reason`, `client_close`, and `server_close`. It also carries session ID, sequence, timestamp, and offset. Missing terminal evidence means completion is unknown, including after a process crash or failed journal write.

`close-handshake` means both close frames were observed and forwarded. Other reasons include peer EOF, read/write failures, `close-timeout`, `write-timeout`, `message-limit`, `turn-limit`, `protocol-error`, `journal-error`, and `daemon-shutdown`.

Before termination, the relay attempts incomplete evidence, a terminal entry, and finalization of the open derived record. If no derived record exists, abnormal termination creates an empty, flagged record.

Sidecar directories use mode 0700. New journals and payload files use mode 0600 on Unix. Payload paths currently remain absolute.

## Derived records

Existing `WS` records remain compatible with existing consumers. Their response bodies still render server data messages as SSE blocks. Request JSON still passes through the existing parser and redactor.

These are derived views. JSON serialization, binary conversion, and SSE framing can change representation. The raw journal, when enabled, is the source for exact message payloads.

The grouping heuristic remains unchanged: the next client data message closes the previous group. Connection termination also closes it. Control messages enter the raw journal without creating extra derived data records.

These temporal groups do not establish causal request/response pairs.
The [v3 exporter](contract-export-v3.md) excludes uncertain groups while preserving raw message rows.
Its positional guard marks sessions ambiguous when requests overlap before a recognized terminal or source boundaries are uncertain.
For documented Responses WebSocket named lanes, it [reconstructs turns](websocket-reconstruction.md) from `stream_id` ordering and matching response IDs.
These exports list exact source-message sequences and use a separate derivation version.
Conflicting, unfinished, and unsupported cases remain raw-only. The exporter never changes capture records.

Observation sequence does not establish application causality. A raw message timestamp describes observation after assembly, not arrival of the first fragment.

## Resource and close policy

- An assembled data message is limited to 16 MiB per direction, including accumulated fragments.
- The decoder rejects an oversized declared length before waiting for its payload.
- A derived response is limited to 32 MiB of rendered SSE and 4,096 events.
- A limit terminates the session. It does not silently continue with missing capture data.
- Capture-limit records carry `stream-truncated-by-capture-limit` and a specific `websocket-message-limit` or `websocket-turn-limit` flag.
- Both close directions use the same path, including early frames attached to the upgrade.
- After the first close frame, the relay allows two seconds for the peer's reply.
- A normal write/flush has a 15-second timeout. During closure, the shorter close deadline applies.
- EOF or a read/write failure marks the current derived record as truncated.
- A turn record is written when the next client message arrives or the session ends. On SIGTERM or Ctrl-C (including `snoop stop`), the daemon ends every open session and waits up to three seconds, so each open turn is written with `stream-truncated-by-capture-stop` and `websocket-daemon-shutdown`. The flag means capture stopped, not that the provider stream failed; check the rendered events for a terminal event. SIGKILL still loses open turns.

These are per-message and per-group logical bounds, not a process RSS limit. Serialization, temporary copies, multiple sessions, and initial HTTP framing add memory use.

## Verified behavior

`tests/websocket_fidelity_test.rs` exercises the public proxy and persisted files. It covers invalid UTF-8 binary bytes, NUL, CRLF, duplicate JSON keys, and retained whitespace. It also checks identical text/binary payloads, ping, pong, close, sequence, direction, session identity, and journal permissions.

The tests read journal entries before connection closure. They also verify that `full` and the default write the journal while reduced presets do not, derived request redaction, configuration round-trips, and compatibility with older serialized capture specs.

A regression test reproduces a UTF-8 preview panic at byte 1000. The fixed helper truncates at a character boundary and preserves the completed capture.

`tests/websocket_lifecycle_test.rs` checks server-initiated closure, early close frames, close timeout, abrupt EOF, and fragmented disconnects in both directions. It also checks declared-length rejection, aggregate fragment limits, response byte/event limits, and a forced payload-storage failure.

## Remaining limits

- Completed messages omit frame masks, RSV bits, and fragment boundaries. Only retained unparsed tails preserve those original frame bytes.
- Hard crashes or task cancellation can lose the assembly prefix still held in memory. The journal does not continuously persist every fragment.
- Full RFC validation remains unfinished. The decoder checks basic opcode, continuation, reserved-bit, and control-frame constraints, but not every protocol rule.
- Storage remains synchronous. The relay also serializes writes across directions, with timeouts rather than independent write queues.
- Derived groups still buffer responses until another client message or termination, within the new bounds.
- Storage exhaustion, cumulative disk use, and total concurrent-session memory lack quotas.
- Journal persistence errors stop that relay path instead of silently skipping a raw message. Recovery after such failures remains unfinished.
- SSE rendering retains its existing edge cases. Raw evidence does not repair derived event-name or line-ending interpretation.
- Parity and replay do not yet consume the message journal. WS wire replay remains unsupported.
- The journal has stable session identity, but derived records still lack explicit message-to-group links.
- Cross-transport effective-context reconstruction remains separate work.

No live provider call is required to run these fidelity tests.
