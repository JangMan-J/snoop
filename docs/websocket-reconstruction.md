# Read-time WebSocket lane reconstruction

## Scope

The contract exporter reconstructs documented OpenAI Responses WebSocket named lanes at read time.
The relay and raw capture records stay unchanged.

The [OpenAI WebSocket guide](https://developers.openai.com/api/docs/guides/websocket-mode) defines `stream_id` as an ordered lane.
Server events echo that lane. Requests within one lane run FIFO without overlap.
Response IDs validate creation and completion. Delta events do not need a response ID because their lane identifies the active response.

A named, flattened `response.create` selects this adapter.
Default-only sessions keep the existing positional guard. Realtime metadata correlation is not implemented.

## Evidence rules

- The journal must have ordered sequences, matching session IDs, verified complete text payloads, and an explicit end.
- A journal persistence failure prevents reconstruction.
- `response.created.response.id` binds the first queued request in its lane.
- Matching `response.completed`, `response.failed`, or `response.incomplete` events close that turn.
- Conflicting IDs, repeated creation events, unknown events, and tagged errors invalidate their lane.
- An untagged error invalidates reconstruction for the whole session.
- Unfinished turns stay raw-only. Proven independent lanes can still export.
- Failed protocol reconstruction never falls back to positional pairing for a named-lane session.

Each reconstructed exchange uses `ws_turn_attribution: "protocol-id"` and derivation version `snoop.ws-responses-lanes.v1`.
Its `ws_correlation` lists the lane, response ID, client sequence, and ordered server sequences.
The bounding message range does not imply that every message inside it belongs to that turn.

The exporter rebuilds response bodies, model observations, and semantic terminals from the selected raw messages.
It reads transport outcomes separately from the session end.
Exchange IDs and capture-line references retain their original client-turn identities.
Raw payload artifacts remain the evidence for event and response-path rows.

## Verification

[Socket tests](../tests/websocket_reconstruction_test.rs) exercise interleaved lanes, queued requests, ambiguous events and damaged journals. A creation event with only a top-level `response_id` cannot establish a turn: the adapter needs `response.created.response.id`.

[The correlator](../src/ws_reconstruct.rs) selects the source sequences. [The exporter](../src/contract_export.rs) writes the resulting exchanges and raw message rows. The [v3 format](contract-export-v3.md) describes how timing and boundary rows apply to WebSocket turns.
