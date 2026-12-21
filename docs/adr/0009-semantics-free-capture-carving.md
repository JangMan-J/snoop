---
status: accepted
---

# ADR 0009: Capture-Time Body Dissection Is Semantics-Free (Structural Carver)

Snoop is a differential witness: its product is comparisons, and semantic identification of a field's *function* is load-bearing only for cross-dialect correspondence — while a wrong label can corrupt a parity verdict, an absent label cannot. We therefore replace registry-driven per-entry extraction (`payload_aliases` → `KnownParams`) with a two-layer design: a deterministic, provider-blind **structural carver** at capture time (`Carving`/`Segment`, `capture_schema` snoop.v2), and regenerable read-time **annotation views** (volatility, correspondence, labels) learned from the corpus. `providers/*.json` is demoted from extraction prerequisite to correspondence seed. Spec: `docs/structural-carver-spec.md`; migration is gated G0–G4 there.

## Considered Options

- **Extend the registry** (more providers, more pointers, provider-aware `build_body_shape`): rejected — hand-maintained tables rot as dialects drift, and confident mislabeling is the worst failure mode for a witness.
- **Semantic dissector at capture time** (detectors that identify "temperature", "messages"): rejected — bakes revisable guesses into immutable records; heuristic changes would retroactively alter shape meaning.

## Consequences

- Carver output must be byte-deterministic per `carve_version`; heuristic evolution requires a version bump, never an in-place change.
- `BodyShape`/`KnownParams` become derived views for backward compatibility; existing records remain readable (`carving: None`).
- "Unknown field" ceases to be a concept — everything is a path-addressed segment; residue is what the annotation layers decline to claim.
- The name `Finding` is avoided for carver output (`CONTEXT.md` reserves it); carver emits `Segment`s.
