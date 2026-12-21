# ADR 0001: Separate payload inspection from proxy connections

## Decision

The proxy handles connections and forwarding. Keep provider matching, request field extraction and event parsing independent of the socket lifecycle.

## Implementation

[Provider matching](../../src/provider_matcher.rs) and [request extraction](../../src/shape_extractor.rs) operate on the supplied headers and payload. The [structural carver](../../src/carver.rs) splits SSE events and records byte spans. These parts can be tested with synthetic messages in memory, without a listening socket or a certificate.
