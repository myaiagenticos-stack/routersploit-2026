"""MCP server for RouterSploit (2026 upgrade): JSON-RPC 2.0 over stdio.

Stdlib only.  Implements the MCP ``initialize`` / ``tools/list`` /
``tools/call`` handshake (plus ``ping``) with exactly three tools:

* ``rsf_list_modules`` -- discover modules
* ``rsf_module_info``  -- module metadata and options
* ``rsf_check``        -- run a module's ``check()`` only
* ``rsf_fingerprint``  -- vendor/model/firmware/service identification
* ``rsf_scan``         -- fingerprint + smart-selected check()-only scan

There is deliberately **no exploit/run tool**.  All policy enforcement
(module-name validation, public-target gate) lives in
``routersploit.agent_api`` and applies here unchanged.

Protocol notes: one JSON-RPC message per line on stdin/stdout; nothing
else is ever written to stdout.  Bad input yields a JSON-RPC error
response, never a crash.  Notifications (no ``id``) get no response.
"""

import json
import sys

from routersploit import agent_api

__all__ = ["serve", "handle_request", "TOOLS", "DEFAULT_PROTOCOL_VERSION"]

DEFAULT_PROTOCOL_VERSION = "2024-11-05"
SERVER_NAME = "routersploit"
SERVER_VERSION = "3.6.0"

TOOLS = [
    {
        "name": "rsf_list_modules",
        "description": "List RouterSploit modules, optionally filtered by "
        "category (exploits, creds, scanners, generic, payloads, encoders).",
        "inputSchema": {
            "type": "object",
            "properties": {
                "category": {"type": "string", "description": "Module category filter"}
            },
            "additionalProperties": False,
        },
    },
    {
        "name": "rsf_module_info",
        "description": "Get metadata (description, authors, references, "
        "devices) and options for one module, e.g. "
        "'exploits/cameras/acti/acm_5611_rce'.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "module": {"type": "string", "description": "Slash-form module name"}
            },
            "required": ["module"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rsf_check",
        "description": "Run only the module's check() against a target to test "
        "whether it appears vulnerable. Never runs the exploit. Private/"
        "loopback/link-local targets are allowed; public targets require "
        "ROUTERSPLOIT_ALLOW_PUBLIC=1 in the server environment.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "module": {"type": "string", "description": "Slash-form module name"},
                "target": {"type": "string", "description": "Target IP or hostname"},
                "port": {"type": "integer", "description": "Target port (optional)"},
                "options": {
                    "type": "object",
                    "description": "Module options to set before check()",
                    "additionalProperties": {
                        "type": ["string", "number", "boolean"]
                    },
                },
            },
            "required": ["module", "target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rsf_fingerprint",
        "description": "Fingerprint a target: vendor/model/firmware/services from "
        "HTTP/TLS/banners/UPnP signatures with confidence. Public targets "
        "require ROUTERSPLOIT_ALLOW_PUBLIC=1.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "timeout": {"type": "number"},
                "snmp": {"type": "boolean"},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
    {
        "name": "rsf_scan",
        "description": "Smart scan: fingerprint, auto-select relevant modules, "
        "run check() only with baseline-diff false-positive reduction and "
        "confidence scoring. Never exploits. Public targets require "
        "ROUTERSPLOIT_ALLOW_PUBLIC=1.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "target": {"type": "string"},
                "timeout": {"type": "number", "description": "overall budget s, max 300"},
                "max_modules": {"type": "integer", "description": "max 100"},
            },
            "required": ["target"],
            "additionalProperties": False,
        },
    },
]


class _RpcError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code
        self.message = message


def _error_response(req_id, code, message):
    return {"jsonrpc": "2.0", "id": req_id, "error": {"code": code, "message": str(message)}}


def _result_response(req_id, result):
    return {"jsonrpc": "2.0", "id": req_id, "result": result}


def _require_str(args, key):
    value = args.get(key)
    if not isinstance(value, str) or not value:
        raise _RpcError(-32602, "missing or invalid parameter: %s" % key)
    return value


def _call_tool(name, args):
    if not isinstance(args, dict):
        raise _RpcError(-32602, "tool arguments must be an object")
    try:
        if name == "rsf_list_modules":
            category = args.get("category")
            if category is not None and not isinstance(category, str):
                raise _RpcError(-32602, "category must be a string")
            modules = agent_api.list_modules(category=category)
            payload = {"count": len(modules), "modules": modules}
        elif name == "rsf_module_info":
            module = args.get("module") or args.get("name")
            if not isinstance(module, str) or not module:
                raise _RpcError(-32602, "missing or invalid parameter: module")
            payload = agent_api.module_info(module)
        elif name == "rsf_check":
            module = _require_str(args, "module")
            target = _require_str(args, "target")
            port = args.get("port")
            options = args.get("options") or {}
            if not isinstance(options, dict):
                raise _RpcError(-32602, "options must be an object")
            payload = agent_api.run_check(module, target=target, port=port, options=options)
        elif name == "rsf_fingerprint":
            from routersploit.core.fingerprint import fingerprint_target

            payload = fingerprint_target(
                _require_str(args, "target"),
                timeout=min(float(args.get("timeout") or 3.0), 30.0),
                do_snmp=bool(args.get("snmp")),
            )
        elif name == "rsf_scan":
            from routersploit.core.smartscan import scan_target

            payload = scan_target(
                _require_str(args, "target"),
                timeout=min(float(args.get("timeout") or 120.0), 300.0),
                max_modules=min(int(args.get("max_modules") or 40), 100),
            )
        else:
            raise _RpcError(-32602, "unknown tool: %s" % (name,))
    except _RpcError:
        raise
    except (ValueError, LookupError) as err:  # includes PolicyError
        raise _RpcError(-32000, str(err)) from err
    return {
        "content": [{"type": "text", "text": json.dumps(payload)}],
        "structuredContent": payload,
        "isError": False,
    }


def handle_request(request):
    """Handle one decoded JSON-RPC message; return a response or None."""
    if not isinstance(request, dict):
        return _error_response(None, -32600, "invalid request: expected an object")
    req_id = request.get("id")
    is_notification = "id" not in request
    method = request.get("method")
    params = request.get("params") or {}
    if not isinstance(method, str):
        if is_notification:
            return None
        return _error_response(req_id, -32600, "invalid request: missing method")
    if not isinstance(params, dict):
        if is_notification:
            return None
        return _error_response(req_id, -32602, "invalid params: expected an object")

    try:
        if method == "initialize":
            client_version = params.get("protocolVersion")
            result = {
                "protocolVersion": client_version
                if isinstance(client_version, str) and client_version
                else DEFAULT_PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": SERVER_NAME, "version": SERVER_VERSION},
                "instructions": "RouterSploit check/info only. rsf_check runs a "
                "module's check() and never exploits; public targets require "
                "ROUTERSPLOIT_ALLOW_PUBLIC=1.",
            }
        elif method == "ping":
            result = {}
        elif method == "tools/list":
            result = {"tools": TOOLS}
        elif method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or not name:
                raise _RpcError(-32602, "missing or invalid parameter: name")
            result = _call_tool(name, params.get("arguments") or {})
        elif method.startswith("notifications/"):
            return None
        else:
            if is_notification:
                return None
            return _error_response(req_id, -32601, "method not found: %s" % method)
    except _RpcError as err:
        if is_notification:
            return None
        return _error_response(req_id, err.code, err.message)
    except Exception as err:  # never crash on bad input / module failure
        if is_notification:
            return None
        return _error_response(req_id, -32603, "internal error: %s: %s" % (type(err).__name__, err))

    if is_notification:
        return None
    return _result_response(req_id, result)


def serve(stdin=None, stdout=None):
    """Run the stdio JSON-RPC loop until EOF. Returns exit code 0."""
    stdin = stdin if stdin is not None else sys.stdin
    stdout = stdout if stdout is not None else sys.stdout
    for line in stdin:
        line = line.strip()
        if not line:
            continue
        try:
            message = json.loads(line)
        except ValueError as err:
            responses = [_error_response(None, -32700, "parse error: %s" % err)]
        else:
            if isinstance(message, list):  # JSON-RPC batch
                responses = [r for r in (handle_request(m) for m in message) if r is not None]
            else:
                response = handle_request(message)
                responses = [response] if response is not None else []
        for response in responses:
            try:
                stdout.write(json.dumps(response) + "\n")
                stdout.flush()
            except (BrokenPipeError, OSError):
                return 0
    return 0


if __name__ == "__main__":
    sys.exit(serve())
