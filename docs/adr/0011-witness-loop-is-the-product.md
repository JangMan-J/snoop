---
status: accepted
---

# ADR 0011: Capture, inspect and export

## Decision

Prioritize the path from a recorded exchange to a reproducible comparison or export.

1. **Capture.** `run`, `capture`, `stdio` and `watch` write exchange records and the sidecars selected by the recording profile.
2. **Inspect.** `tool-contract` and `diff` read existing captures. Use artifact digests to identify payloads; previews may be truncated.
3. **Export.** `db export-contract` writes a [v3 bundle](../contract-export-v3.md) that a consumer can read independently of the capture directory.

The capture pipeline, structural carver, storage, provider matching and watch service support this path. A database index is a derived view, not a replacement for the original sidecars.

## Maintenance scope

Keep `live`, `replay`, `correspond`, `map`, `parity` and `stub` covered by tests. These commands share capture readers with the core workflow. Removing them would break existing workflows without simplifying the shared formats. Limit changes specific to them to fixes unless a new decision expands their scope.

A [parity audit](../../src/parity_audit.rs) uses the semantic diff engine but has additional responsibilities: reporting coverage, assessing attribution and identifying missing evidence. A two-capture diff remains useful without that audit.
