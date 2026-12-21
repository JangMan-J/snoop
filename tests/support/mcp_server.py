#!/usr/bin/env python3
"""Minimal synthetic stdio MCP server for byte-level round-trip tests.

Exposes `lookup_shelf` and the synthetic `shelf://layout` text resource.
Newline-delimited JSON-RPC 2.0 on stdin/stdout; standard library only.
Resource responses follow the MCP 2025-06-18 server/resources specification.
"""
import json
import sys

SHELVES = {"amber": 1, "cobalt": 2, "crimson": 3, "ivory": 4, "jade": 5, "olive": 6, "pearl": 7, "slate": 8}

TOOL = {
    "name": "lookup_shelf",
    "description": "Return the shelf number that holds the lamp of the given colour.",
    "inputSchema": {
        "type": "object",
        "properties": {"colour": {"type": "string", "description": "Lamp colour, for example jade."}},
        "required": ["colour"],
    },
}

RESOURCE = {
    "uri": "shelf://layout",
    "name": "shelf-layout",
    "description": "Reference document mapping lamp colours to shelf numbers.",
    "mimeType": "text/plain",
}
RESOURCE_TEXT = "Shelf layout:\n" + "".join(f"Shelf {number}: {colour} lamp.\n" for colour, number in SHELVES.items())


def result(request_id, value):
    return {"jsonrpc": "2.0", "id": request_id, "result": value}


def handle(message):
    method = message.get("method")
    request_id = message.get("id")
    if request_id is None:
        return None  # notification
    params = message.get("params")
    if method in ("resources/list", "resources/read"):
        if "params" in message and not isinstance(params, dict):
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "params must be an object"}}
        params = params or {}
        if method == "resources/list":
            if "cursor" in params:  # This single-page fixture never issues a cursor.
                return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "Invalid cursor"}}
            return result(request_id, {"resources": [RESOURCE]})
        uri = params.get("uri")
        if not isinstance(uri, str) or not uri:
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32602, "message": "uri must be a nonempty string"}}
        if uri != RESOURCE["uri"]:
            return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32002, "message": "Resource not found", "data": {"uri": uri}}}
        return result(request_id, {"contents": [{"uri": uri, "mimeType": RESOURCE["mimeType"], "text": RESOURCE_TEXT}]})
    if not isinstance(params, dict):
        params = {}
    if method == "initialize":
        return result(request_id, {
            "protocolVersion": params.get("protocolVersion", "2025-06-18"),
            "capabilities": {"tools": {}, "resources": {}},
            "serverInfo": {"name": "snoop-probe", "version": "1.0.0"},
        })
    if method == "tools/list":
        return result(request_id, {"tools": [TOOL]})
    if method == "tools/call":
        arguments = params.get("arguments")
        if not isinstance(arguments, dict):
            arguments = {}
        colour = arguments.get("colour")
        colour = colour.lower() if isinstance(colour, str) else ""
        shelf = SHELVES.get(colour)
        text = f"The {colour} lamp is on shelf {shelf}." if shelf else f"No {colour} lamp is known."
        return result(request_id, {"content": [{"type": "text", "text": text}], "isError": shelf is None})
    if method == "ping":
        return result(request_id, {})
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": -32601, "message": f"unknown method {method}"}}


for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    try:
        message = json.loads(line)
    except json.JSONDecodeError as error:
        reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": f"parse error: {error}"}}
    else:
        if isinstance(message, dict):
            reply = handle(message)
        else:
            reply = {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "expected a JSON object"}}
    if reply is not None:
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()
