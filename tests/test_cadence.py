"""Cadence mapping tests: SSE byte ends -> transport-read arrivals."""
import importlib.util
import json
import tempfile
import unittest
from pathlib import Path

SPEC = importlib.util.spec_from_file_location(
    "cadence", Path(__file__).resolve().parents[1] / "scripts/cadence.py"
)
cadence = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(cadence)


def sse(event):
    return ("data: " + json.dumps(event) + "\n\n").encode()


class CadenceTests(unittest.TestCase):
    def make_capture(self, root, events, chunk_lens_offsets, ts="2026-11-19T00:00:00+00:00"):
        side = root / "sidecars"
        side.mkdir(parents=True, exist_ok=True)
        body = b"".join(sse(e) for e in events)
        (side / "b1.body").write_bytes(body)
        (side / "t1.http.timing.json").write_text(json.dumps({
            "version": 1,
            "granularity": "transport-read",
            "chunks": [{"len": n, "offset_us": o} for n, o in chunk_lens_offsets],
        }))
        record = {
            "exchange_id": "x1",
            "timestamp": ts,
            "request": {"target_host": "h", "path": "/v1/responses", "model": "m"},
            "response": {
                "body_ref": {"path": str(side / "b1.body")},
                "timing_ref": {"path": str(side / "t1.http.timing.json")},
            },
        }
        return record, root / "capture_x.jsonl", body

    def test_reasoning_to_output_gap_comes_from_read_offsets(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            events = [
                {"type": "response.reasoning_summary_text.delta", "output_index": 0, "delta": "hmm"},
                {"type": "response.output_text.delta", "output_index": 1, "content_index": 0, "delta": "42"},
            ]
            body_len = sum(len(sse(e)) for e in events)
            first = len(sse(events[0]))
            record, cap, _ = self.make_capture(
                root, events, [(first, 100_000), (body_len - first, 450_000)]
            )
            out = cadence.analyze_record(record, cap, show_text=True)
            self.assertEqual(out["reasoning_to_output_ms"], 350.0)
            self.assertEqual(out["reasoning_text"], "hmm")
            self.assertEqual(out["output_text"], "42")

    def test_events_in_one_read_share_arrival_not_fabricated_cadence(self):
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            events = [
                {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "a"},
                {"type": "response.output_text.delta", "output_index": 0, "content_index": 0, "delta": "b"},
            ]
            body_len = sum(len(sse(e)) for e in events)
            record, cap, _ = self.make_capture(root, events, [(body_len, 10_000)])
            out = cadence.analyze_record(record, cap)
            self.assertEqual(out["streams"]["output"]["zero_gap_deltas"], 1)


if __name__ == "__main__":
    unittest.main()
