"""Synthetic MCP stdio protocol checks; no agy execution, registration or model calls."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

ROOT = Path(__file__).resolve().parents[1]
SERVER = ROOT / "tests/support/mcp_server.py"


def request(method, params=None, *, include_params=True):
    message = {"jsonrpc": "2.0", "id": 1, "method": method}
    if include_params:
        message["params"] = params
    return message


class McpServerTests(unittest.TestCase):
    def exchange(self, messages):
        wire = []
        expected_ids = []
        for index, message in enumerate(messages):
            message = {**message, "id": index}
            expected_ids.append(index)
            wire.append(json.dumps(message))
        process = subprocess.run([sys.executable, str(SERVER)], input="\n".join(wire) + "\n",
                                 text=True, capture_output=True, timeout=5, check=True)
        self.assertEqual(process.stderr, "")
        replies = [json.loads(line) for line in process.stdout.splitlines()]
        self.assertEqual([r["id"] for r in replies], expected_ids)
        self.assertTrue(all(r["jsonrpc"] == "2.0" for r in replies))
        return replies

    def test_initialize_advertises_tools_and_resources(self):
        reply, = self.exchange([request("initialize", {"protocolVersion": "2025-06-18"})])
        self.assertEqual(reply["result"]["protocolVersion"], "2025-06-18")
        self.assertEqual(reply["result"]["capabilities"], {"tools": {}, "resources": {}})

    def test_list_and_read_resource(self):
        listed, read = self.exchange([request("resources/list", include_params=False),
                                     request("resources/read", {"uri": "shelf://layout"})])
        self.assertNotIn("nextCursor", listed["result"])
        resource, = listed["result"]["resources"]
        self.assertEqual(resource["uri"], "shelf://layout")
        self.assertEqual(resource["name"], "shelf-layout")
        self.assertEqual(resource["mimeType"], "text/plain")
        content, = read["result"]["contents"]
        self.assertEqual(content["uri"], resource["uri"])
        self.assertEqual(content["mimeType"], "text/plain")
        self.assertEqual(content["text"], "Shelf layout:\nShelf 1: amber lamp.\nShelf 2: cobalt lamp.\n"
                         "Shelf 3: crimson lamp.\nShelf 4: ivory lamp.\nShelf 5: jade lamp.\n"
                         "Shelf 6: olive lamp.\nShelf 7: pearl lamp.\nShelf 8: slate lamp.\n")

    def test_unknown_uri(self):
        reply, = self.exchange([request("resources/read", {"uri": "shelf://missing"})])
        self.assertEqual(reply["error"], {"code": -32002, "message": "Resource not found",
                                          "data": {"uri": "shelf://missing"}})

    def test_malformed_resource_params_do_not_end_stream(self):
        messages = [request(method, params) for method in ("resources/list", "resources/read")
                    for params in (None, [], "bad", 7, False)]
        messages += [request("resources/read", params) for params in
                     ({}, {"uri": None}, {"uri": []}, {"uri": 7}, {"uri": False}, {"uri": ""})]
        messages.append(request("resources/read", include_params=False))
        replies = self.exchange(messages + [request("ping", {})])
        self.assertTrue(all(r["error"]["code"] == -32602 for r in replies[:-1]))
        self.assertEqual(replies[-1]["result"], {})

    def test_invalid_cursors(self):
        replies = self.exchange([request("resources/list", {"cursor": cursor})
                                 for cursor in ("unknown", "", None, 7, [])])
        self.assertTrue(all(r["error"]["code"] == -32602 for r in replies))

    def test_existing_tool_behavior_preserved(self):
        messages = [request("tools/list", {}),
                    request("tools/call", {"name": "lookup_shelf", "arguments": {"colour": "JADE"}}),
                    request("tools/call", {"arguments": {"colour": "unknown"}})]
        messages += [request("tools/call", params) for params in
                     ("bad", {"arguments": []}, {"arguments": {"colour": 7}})]
        listed, success, unknown, *malformed = self.exchange(messages)
        self.assertEqual([t["name"] for t in listed["result"]["tools"]], ["lookup_shelf"])
        self.assertEqual(success["result"], {"content": [{"type": "text", "text": "The jade lamp is on shelf 5."}], "isError": False})
        self.assertTrue(unknown["result"]["isError"])
        self.assertTrue(all(r["result"]["isError"] for r in malformed))

    def test_notifications_and_invalid_json_keep_existing_behavior(self):
        process = subprocess.run([sys.executable, str(SERVER)],
                                 input='{"jsonrpc":"2.0","method":"notifications/initialized"}\n[1]\n{\n',
                                 text=True, capture_output=True, timeout=5, check=True)
        replies = [json.loads(line) for line in process.stdout.splitlines()]
        self.assertEqual([r["error"]["code"] for r in replies], [-32600, -32700])
        self.assertTrue(all(r["id"] is None for r in replies))


if __name__ == "__main__":
    unittest.main()
