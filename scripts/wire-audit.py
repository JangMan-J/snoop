#!/usr/bin/env python3
"""Sanitized per-exchange wire audit of one snoop capture run directory.

Reads every capture_*.jsonl in <run_dir> (a run dir holds one file per
completed response batch, not one file per run) plus the digest-verified
sidecars they reference, and writes a JSON audit with NO message content
and NO credentials: request/response digests, ms UTC timestamps,
relative-to-trial times, effort/thinking/model fields, provider usage from
message_delta (actual, never estimated), stop reasons, block/event counts,
tool_use and message_stop arrival times from the per-chunk timing sidecar,
and server request ids.

Usage:
    python3 scripts/wire-audit.py <run_dir> --trial-start <UTC ISO> --out <audit.json>

Standard library only. Reads captures and sidecars; writes one file.
"""
from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
from pathlib import Path


def parse_time(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s)


def sidecar_bytes(ref: dict, run_dir: Path, sidecar_root: Path) -> bytes:
    """Digest-verified raw bytes for an http_raw_body_ref. Raises on mismatch."""
    target = Path(ref["path"])
    raw = target.read_bytes() if target.is_file() else (sidecar_root / target.name).read_bytes()
    digest = ref["digest"]
    if hashlib.sha256(raw).hexdigest() != digest["sha256"] or len(raw) != digest["len"]:
        raise SystemExit(f"sidecar digest mismatch for {target.name}")
    return raw


def _safe_json(data: str | None) -> dict:
    """Parse one SSE data payload; non-JSON sentinels (e.g. [DONE]) become {}."""
    if not data:
        return {}
    try:
        value = json.loads(data)
    except json.JSONDecodeError:
        return {}
    return value if isinstance(value, dict) else {}


def parse_sse(raw: bytes) -> dict:
    """Metadata-only SSE parse: event counts, block types in order, thinking/text
    char totals, stop reason, provider usage. Never returns content.

    Handles two shapes: Anthropic Messages SSE (`event:` + `data:` lines) and
    OpenAI Chat-Completions SSE (`data:`-only lines; finish_reason, usage, and
    the serving `provider` ride on the chunk objects themselves).
    """
    decoded = raw.decode("utf-8", "replace")
    counts: dict[str, int] = {}
    blocks: list[str] = []
    think_chars = 0
    text_chars = 0
    tool_call_count = 0
    stop = None
    usage = None
    msg_id = None
    providers: list[str] = []
    chunks = 0
    for block in decoded.split("\n\n"):
        ev = data = None
        for line in block.split("\n"):
            if line.startswith("event:"):
                ev = line[6:].strip()
            elif line.startswith("data:"):
                data = line[5:].strip()
        if not ev and not data:
            continue
        j = _safe_json(data)
        if ev is not None:
            counts[ev] = counts.get(ev, 0) + 1
        else:
            counts["data"] = counts.get("data", 0) + 1
        if ev == "message_start":
            msg_id = j.get("message", {}).get("id")
        if ev == "content_block_start":
            blocks.append(j.get("content_block", {}).get("type"))
        if ev == "content_block_delta":
            dl = j.get("delta", {}) if isinstance(j.get("delta"), dict) else {}
            if dl.get("type") == "thinking_delta":
                think_chars += len(str(dl.get("thinking", "")))
            if dl.get("type") == "text_delta":
                text_chars += len(str(dl.get("text", "")))
        if ev == "message_delta":
            stop = j.get("delta", {}).get("stop_reason")
            usage = j.get("usage")
        # OpenAI-shape chunk: no event line; content, finish, usage, provider on the chunk.
        if ev is None and isinstance(j.get("choices"), list):
            chunks += 1
            if not msg_id and isinstance(j.get("id"), str):
                msg_id = j["id"]
            provider = j.get("provider")
            if isinstance(provider, str) and provider not in providers:
                providers.append(provider)
            for choice in j["choices"]:
                if not isinstance(choice, dict):
                    continue
                finish = choice.get("finish_reason")
                if finish:
                    stop = finish
                delta = choice.get("delta", {}) if isinstance(choice.get("delta"), dict) else {}
                text_chars += len(str(delta.get("content", "") or ""))
                for call in delta.get("tool_calls", []) or []:
                    if isinstance(call, dict):
                        tool_call_count += 1
        if isinstance(j.get("usage"), dict):
            usage = j["usage"]
    out: dict = {
        "event_counts": counts, "blocks_in_order": blocks,
        "thinking_chars": think_chars, "text_chars": text_chars,
        "stop_reason": stop, "message_id": msg_id, "provider_final_usage": usage,
    }
    if chunks:
        out["openai_chunks"] = chunks
        out["openai_tool_calls"] = tool_call_count
    if providers:
        out["chunk_providers"] = providers
    return out


def audit_exchange(rec: dict, run_dir: Path, sidecar_root: Path, trial: dt.datetime) -> dict:
    req = rec.get("request", {})
    resp = rec.get("response", {})
    start = parse_time(rec["timestamp"])
    end = start + dt.timedelta(milliseconds=rec.get("duration_ms", 0))
    # Request body: digest-verified sidecar when present, else the record's
    # known_params/unknown_params projection (same fields, no content).
    body: dict = {}
    body_ref = req.get("http_raw_body_ref")
    if body_ref:
        try:
            body = json.loads(sidecar_bytes(body_ref, run_dir, sidecar_root))
        except Exception as error:
            body = {"_sidecar_error": type(error).__name__}
    else:
        for key in ("known_params", "unknown_params"):
            part = req.get(key)
            if isinstance(part, dict):
                body.update(part)
    messages = body.get("messages", [])
    tools = body.get("tools", [])
    rh = req.get("headers", {}) or {}
    hdrs = resp.get("headers", {}) or {}
    reported = (resp.get("reported_models") or [{}])[0].get("model")
    entry: dict = {
        "exchange_id": rec.get("exchange_id"),
        "capture_file": None,
        "request_start_utc": start.isoformat(),
        "response_end_utc": end.isoformat(),
        "duration_ms": rec.get("duration_ms"),
        "rel_to_trial_start_s": {
            "request_start": round((start - trial).total_seconds(), 3),
            "response_end": round((end - trial).total_seconds(), 3),
        },
        "request": {
            "method": req.get("method"),
            "url_path": (req.get("path") or "")[:80],
            "model": req.get("model") or body.get("model"),
            "effort": (body.get("output_config") or {}).get("effort"),
            "reasoning": body.get("reasoning"),
            "thinking": body.get("thinking"),
            "max_tokens": body.get("max_tokens"),
            "stream": body.get("stream"),
            "messages": len(messages) if isinstance(messages, list) else None,
            "tools": len(tools) if isinstance(tools, list) else None,
            "system_present": "system" in body,
            "client_declared_timeout_header": rh.get("x-stainless-timeout"),
        },
        "response": {
            "status": resp.get("status"),
            "transport_flags": rec.get("transport_flags"),
            "server_request_id": hdrs.get("request-id") or hdrs.get("x-request-id"),
            "fireworks_server_ttft_header": hdrs.get("fireworks-server-time-to-first-token"),
            "reported_model": reported,
            "model_match": (req.get("model") or body.get("model")) == reported,
        },
        "digests": {},
    }
    if body_ref:
        entry["digests"]["request_body_sha256"] = body_ref["digest"]["sha256"]
    rref = resp.get("http_raw_body_ref")
    if rref:
        entry["digests"]["response_body_sha256"] = rref["digest"]["sha256"]
        entry["digests"]["response_bytes"] = rref["digest"]["len"]
    else:
        entry["response"]["body_preview_status"] = resp.get("status")
    # Credential presence check: names only, never values. Snoop's redaction
    # marks secrets as `Secret <len> sha256:…` or replaces the credential with
    # a `<len=N>` marker (e.g. `Bearer <len=73> sha256:…`); either counts.
    creds = {}
    for key, value in (req.get("headers", {}) or {}).items():
        if "auth" in key.lower() or "key" in key.lower() or "token" in key.lower():
            text = str(value)
            redacted = text.startswith("Secret") or "<len=" in text
            creds[key] = "redacted" if redacted else "UNREDACTED"
    entry["credential_headers"] = creds
    # Response body metadata + arrival times from the per-chunk timing sidecar.
    if rref:
        raw = sidecar_bytes(rref, run_dir, sidecar_root)
        ctype = (hdrs.get("content-type") or "")
        if "text/event-stream" in ctype:
            sse = parse_sse(raw)
            entry["response"].update({
                "message_id": sse.pop("message_id"),
                "stop_reason": sse.pop("stop_reason"),
                "blocks_in_order": sse.pop("blocks_in_order"),
                "event_counts": sse.pop("event_counts"),
                "thinking_chars": sse.pop("thinking_chars"),
                "text_chars": sse.pop("text_chars"),
                "provider_final_usage": sse.pop("provider_final_usage"),
                "usage_source": "provider usage object in the stream (actual, not estimated)",
            })
            # OpenAI-shape chunks carry per-chunk serving-operator claims and
            # tool calls; copy them through when the parser found any.
            for key in ("openai_chunks", "openai_tool_calls", "chunk_providers"):
                if key in sse:
                    entry["response"][key] = sse[key]
        else:
            entry["response"]["non_sse_bytes"] = len(raw)
        tref = resp.get("timing_ref")
        chunks: list = []
        if tref:
            try:
                tpath = Path(tref["path"])
                tpath = tpath if tpath.is_file() else sidecar_root / tpath.name
                timing = json.loads(tpath.read_text())
            except (OSError, json.JSONDecodeError) as error:
                entry["timing_error"] = type(error).__name__
            else:
                chunks = timing.get("chunks", []) if isinstance(timing, dict) else []
            if chunks:
                entry["arrival_s_after_request"] = {
                    "first_byte": chunks[0]["offset_us"] / 1e6,
                    "last_byte": chunks[-1]["offset_us"] / 1e6,
                    "read_chunks": len(chunks),
                }
                needle = b'"type":"tool_use"'
                cum = 0
                for chunk in chunks:
                    cum += chunk["len"]
                    if cum > raw.find(needle) >= 0:
                        entry["arrival_s_after_request"]["tool_use_block_start"] = chunk["offset_us"] / 1e6
                        break
                stop_ev = b"event: message_stop"
                cum = 0
                for chunk in chunks:
                    cum += chunk["len"]
                    if cum > raw.find(stop_ev) >= 0:
                        entry["arrival_s_after_request"]["message_stop"] = chunk["offset_us"] / 1e6
                        break
    return entry


def main() -> None:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("run_dir", type=Path, help="snoop capture run dir (reads every capture_*.jsonl)")
    ap.add_argument("--trial-start", required=True, help="controller trial-start UTC, ISO 8601")
    ap.add_argument("--out", type=Path, required=True, help="audit JSON to write")
    args = ap.parse_args()
    trial = parse_time(args.trial_start)
    sidecar_root = args.run_dir.parents[2] / "sidecars"
    files = sorted(args.run_dir.glob("capture_*.jsonl"))
    if not files:
        raise SystemExit(f"no capture_*.jsonl in {args.run_dir}")
    exchanges = []
    skipped_lines = 0
    for path in files:
        for line in path.read_bytes().splitlines():
            try:
                rec = json.loads(line)
            except json.JSONDecodeError:
                skipped_lines += 1
                continue
            entry = audit_exchange(rec, args.run_dir, sidecar_root, trial)
            entry["capture_file"] = path.name
            exchanges.append(entry)
    audit = {
        "audit": "snoop wire audit, sanitized (no message content, no credentials)",
        "run_dir": str(args.run_dir),
        "trial_start_utc": trial.isoformat(),
        "exchange_count": len(exchanges),
        "raw_material": "capture_*.jsonl + sidecars/<sha256>.* in model-capture-logs/ (local, gitignored)",
        "exchanges": exchanges,
    }
    args.out.write_text(json.dumps(audit, indent=2, sort_keys=True) + "\n")
    mism = sum(1 for e in exchanges if (m := e["response"].get("model_match")) is not None and not m)
    print(json.dumps({"exchanges": len(exchanges), "skipped_lines": skipped_lines, "model_mismatches": mism, "wrote": str(args.out)}))


if __name__ == "__main__":
    main()
