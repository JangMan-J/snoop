#!/usr/bin/env python3
"""Cadence view over one or more snoop captures.

Maps each SSE event in a response to the transport read that completed
it (the same byte-end rule as contract export's arrival_read_index),
then reports per-stream inter-delta gaps in milliseconds and the
reasoning-to-output transition per exchange. Overlapping exchanges to
the same host/path are listed on one absolute timeline, so concurrent
streams (main agent, title, summary, subagents) can be told apart by
exchange first and cadence second.

Arrival means "observed complete at snoop", not provider emission:
events that share one transport read share one arrival offset, and
their internal cadence is unrecoverable from this evidence. Gaps are
reported as measured, never interpolated.

Usage: scripts/cadence.py [--format json|text] [--show-text] CAPTURE...
"""
import argparse
import json
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path


def ref_path(ref, capture_path, suffix):
    if isinstance(ref, dict):
        p = ref.get("path")
        if p and Path(p).exists():
            return Path(p)
        sha = (ref.get("digest") or {}).get("sha256")
    else:
        sha = ref
    if not sha:
        return None
    for parent in capture_path.parents:
        candidate = parent / "sidecars" / f"{sha}.{suffix}"
        if candidate.exists():
            return candidate
    return None


def parse_sse_blocks(data):
    """Split bytes into (byte_start, byte_end, data_text) per SSE block."""
    blocks = []
    lines = []
    start = 0
    while start < len(data):
        nl = data.find(b"\n", start)
        if nl == -1:
            lines.append((data[start:].rstrip(b"\r"), start, len(data)))
            break
        lines.append((data[start:nl].rstrip(b"\r"), start, nl + 1))
        start = nl + 1
    block_start = None
    datas = []
    for content, ls, le in lines:
        if block_start is None:
            block_start = ls
        if content == b"":
            if datas:
                blocks.append((block_start, le, b"\n".join(datas)))
            datas = []
            block_start = None
            continue
        if content.startswith(b"data:"):
            datas.append(content[5:].lstrip(b" "))
    if datas:
        blocks.append((block_start or 0, len(data), b"\n".join(datas)))
    return blocks


def arrival_ms(chunks, cumulative, byte_end):
    for chunk, cum in zip(chunks, cumulative):
        if cum >= byte_end:
            return chunk["offset_us"] / 1000.0
    return None


def stream_kind(event_type):
    if "reasoning" in event_type:
        return "reasoning"
    if "output_text" in event_type:
        return "output"
    return "other"


def analyze_record(record, capture_path, show_text=False):
    req = record.get("request") or {}
    resp = record.get("response") or {}
    timing_path = ref_path(resp.get("timing_ref"), capture_path, "http.timing.json")
    body_path = ref_path(resp.get("body_ref"), capture_path, "body")
    if timing_path is None or body_path is None:
        return None
    chunks = json.loads(timing_path.read_text()).get("chunks") or []
    cumulative = []
    total = 0
    for c in chunks:
        total += c.get("len", 0)
        cumulative.append(total)
    body = body_path.read_bytes()
    if total != len(body):
        # Timing covers the wire entity; a decoded view of different
        # length cannot be mapped honestly.
        return {"exchange_id": record.get("exchange_id"), "gap": "timing/entity length mismatch"}
    events = []
    prev_arrival = None
    texts = {"reasoning": [], "output": []}
    for index, (bs, be, data) in enumerate(parse_sse_blocks(body)):
        try:
            event = json.loads(data)
        except Exception:
            continue
        etype = event.get("type") or ""
        arr = arrival_ms(chunks, cumulative, be)
        gap = None if prev_arrival is None or arr is None else round(arr - prev_arrival, 3)
        prev_arrival = arr
        delta = event.get("delta") if isinstance(event.get("delta"), str) else ""
        kind = stream_kind(etype)
        if kind in texts and delta:
            texts[kind].append(delta)
        events.append({
            "index": index,
            "type": etype,
            "kind": kind,
            "output_index": event.get("output_index"),
            "content_index": event.get("content_index"),
            "delta_len": len(delta),
            "arrival_ms": arr,
            "gap_ms": gap,
        })
    streams = {}
    for kind in ("reasoning", "output"):
        deltas = [e for e in events if e["kind"] == kind and e["delta_len"] > 0]
        gaps = []
        prev = None
        for e in deltas:
            if prev is not None and e["arrival_ms"] is not None:
                gaps.append(round(e["arrival_ms"] - prev, 3))
            prev = e["arrival_ms"]
        streams[kind] = {
            "deltas": len(deltas),
            "first_ms": deltas[0]["arrival_ms"] if deltas else None,
            "last_ms": deltas[-1]["arrival_ms"] if deltas else None,
            "gap_min_ms": min(gaps) if gaps else None,
            "gap_median_ms": statistics.median(gaps) if gaps else None,
            "gap_max_ms": max(gaps) if gaps else None,
            "zero_gap_deltas": sum(1 for g in gaps if g == 0),
        }
    transition = None
    if streams["reasoning"]["last_ms"] is not None and streams["output"]["first_ms"] is not None:
        transition = round(streams["output"]["first_ms"] - streams["reasoning"]["last_ms"], 3)
    out = {
        "exchange_id": record.get("exchange_id"),
        "timestamp": record.get("timestamp"),
        "host": req.get("target_host"),
        "path": req.get("path"),
        "model": req.get("model"),
        "prompt_cache_key": (req.get("unknown_params") or {}).get("prompt_cache_key"),
        "events": events,
        "streams": streams,
        "reasoning_to_output_ms": transition,
    }
    if show_text:
        out["reasoning_text"] = "".join(texts["reasoning"])[:1000]
        out["output_text"] = "".join(texts["output"])[:1000]
    return out


def load_records(paths):
    files = []
    for raw in paths:
        p = Path(raw)
        if p.is_dir():
            files.extend(sorted(p.rglob("capture_*.jsonl")))
        else:
            files.append(p)
    for f in files:
        for line in f.read_text().splitlines():
            if line.strip():
                yield json.loads(line), f


def parse_ts(value):
    try:
        return datetime.fromisoformat(value.replace("Z", "+00:00")).astimezone(timezone.utc)
    except Exception:
        return None


def overlaps(analyzed):
    spans = []
    for a in analyzed:
        start = parse_ts(a.get("timestamp") or "")
        last = max((e["arrival_ms"] or 0 for e in a.get("events", [])), default=0)
        if start is not None:
            spans.append((start, last, a))
    pairs = []
    for i, (s1, d1, a) in enumerate(spans):
        for s2, d2, b in spans[i + 1:]:
            e1 = s1.timestamp() * 1000 + d1
            e2 = s2.timestamp() * 1000 + d2
            lo = max(s1.timestamp() * 1000, s2.timestamp() * 1000)
            hi = min(e1, e2)
            if hi > lo and a.get("host") == b.get("host") and a.get("path") == b.get("path"):
                pairs.append({
                    "a": a.get("exchange_id"),
                    "b": b.get("exchange_id"),
                    "overlap_ms": round(hi - lo, 1),
                })
    return pairs


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("captures", nargs="+", help="capture .jsonl files or directories")
    ap.add_argument("--format", choices=("text", "json"), default="text")
    ap.add_argument("--show-text", action="store_true", help="include reasoning/output text snippets")
    args = ap.parse_args(argv)
    analyzed = []
    for record, path in load_records(args.captures):
        result = analyze_record(record, path, show_text=args.show_text)
        if result is not None and result.get("events"):
            analyzed.append(result)
    pairs = overlaps(analyzed)
    if args.format == "json":
        print(json.dumps({"exchanges": analyzed, "overlaps": pairs}, indent=2))
        return 0
    for a in analyzed:
        print(f"{a.get('timestamp')} {a.get('host')}{a.get('path')} model={a.get('model')}")
        for kind in ("reasoning", "output"):
            s = a["streams"][kind]
            print(
                f"  {kind}: deltas={s['deltas']} first={s['first_ms']}ms last={s['last_ms']}ms "
                f"gaps min/med/max={s['gap_min_ms']}/{s['gap_median_ms']}/{s['gap_max_ms']}ms "
                f"zero-gap={s['zero_gap_deltas']}"
            )
        print(f"  reasoning->output: {a.get('reasoning_to_output_ms')} ms")
        if args.show_text:
            print(f"  reasoning: {a.get('reasoning_text')!r}")
            print(f"  output: {a.get('output_text')!r}")
    for p in pairs:
        print(f"overlap {p['a']} x {p['b']}: {p['overlap_ms']} ms")
    return 0


if __name__ == "__main__":
    sys.exit(main())
