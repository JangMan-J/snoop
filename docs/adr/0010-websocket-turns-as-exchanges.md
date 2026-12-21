---
status: accepted
---

# ADR 0010: WebSocket Message Evidence and Derived Exchanges

## Initial implementation

Snoop relays WebSocket upgrades through plain HTTP and intercepted TLS. It forwards frame bytes and separately assembles messages for capture. The relay removes the extension offer, so upstream servers cannot negotiate compression through that offer.

The initial representation contains a handshake record and derived `WS` records. Each client data message opens a group. Subsequent server data messages form its response until the next client data message or termination.

Server messages render as SSE blocks for existing carving and display code. This reuse does not establish lossless capture or equivalent HTTP/WS pairing. Group boundaries are temporal observations, not application completion boundaries.

## Fidelity amendment

The user selected a separate raw opt-in to preserve existing body-secret redaction.

`ws-raw` now enables an append-only message journal and exact payload sidecars. Existing presets, including `full`, do not enable it. A leading preset can combine with the raw target, for example `full,ws-raw`.

The journal records session identity, sequence, direction, opcode, timestamp, and an exact payload reference. It includes complete text, binary, ping, pong, and close messages. The handshake exchange UUID identifies the session and journal filename.

Payloads remain unredacted in this explicitly selected mode. Existing derived request records retain redaction. The SSE representation is a derived convenience view, not the only evidence when raw capture is enabled.

The journal preserves message bytes, not original frame encoding. Completed messages omit masks, fragmentation boundaries, and reserved bits. Incomplete assemblies now retain decoded prefixes and unparsed frame tails as separate evidence.

See [WebSocket capture](../websocket-capture.md) for configuration, artifact fields, verification, and remaining limits.

## Alternatives

- A single session-shaped request/response record cannot directly support current turn matching.
- Protocol-aware capture boundaries embed provider semantics in the transport path. Protocol-aware views belong at read time, consistent with ADR 0009.
- Raw frame capture offers stronger transport evidence but requires a separate framing contract. The current amendment preserves complete message evidence first.
- Enabling raw bytes through `full` silently weakens existing request-body redaction. The explicit target avoids that policy change.

## Consequences

Codex WS prewarm can carry instructions and tools before the answered message. Later messages can carry only new input. Effective-context parity therefore requires session-aware reconstruction, distinct from raw wire comparison.

Handshake and prewarm records share endpoint paths with answered messages. They can affect pairing or appear unmatched. A self-comparison does not verify correct matching across transports.

Event-oriented APIs can generate many small derived records. Raw sequence describes observation order, not causal request/response pairing.

Wire replay skips flagged WebSocket records and reports `skipped_websocket`. It does not reconstruct sessions or consume the raw journal yet.

Raw messages persist incrementally. Derived response groups still accumulate in memory, within byte and event-count bounds. Declared and fragmented messages have a separate size bound.

Either peer can initiate closure. The relay forwards the reply or records timeout/failure, then finalizes the derived record and raw terminal evidence. Incomplete evidence is explicit and separate from complete payloads.

Hard-crash fragment durability, independent write queues, disk quotas, full protocol validation, and effective-context parity remain separate work.
