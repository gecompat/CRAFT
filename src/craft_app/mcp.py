"""A single-user MCP server over UTF-8, newline-delimited JSON-RPC."""

import json
import sys

from . import __version__

PROTOCOL = "2025-11-25"
MODES = ("hybrid", "exact", "semantic")
TOOLS = [
    {
        "name": "search",
        "description": "Search accessible evidence. Use a returned anchor with open.",
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 1},
                "mode": {"type": "string", "enum": list(MODES), "default": "hybrid"},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "open",
        "description": "Read one accessible evidence page by its search anchor.",
        "inputSchema": {
            "type": "object",
            "properties": {"anchor": {"type": "string", "minLength": 1}},
            "required": ["anchor"],
            "additionalProperties": False,
        },
    },
]

KNOWLEDGE = {
    "knowledge_search": ("query", "Find accessible knowledge in the configured context."),
    "knowledge_open": ("key", "Read one accessible statement."),
    "knowledge_skills": (None, "List available knowledge skills."),
    "knowledge_skill": ("key", "Inspect a skill definition if allowed."),
    "knowledge_run": ("key", "Read the current answer from a knowledge skill."),
}


def tools_for(service):
    """Keep the original tool list when no knowledge module is bound."""
    if not callable(getattr(service, "knowledge_request", None)):
        return TOOLS
    result = TOOLS.copy()
    for name, (field, description) in KNOWLEDGE.items():
        schema = {"type": "object", "properties": {}, "additionalProperties": False}
        if field:
            schema["properties"][field] = {"type": "string", "minLength": 1, "maxLength": 1024}
            schema["required"] = [field]
        result.append({"name": name, "description": description, "inputSchema": schema})
    return result


class InvalidArguments(ValueError):
    """The request did not match a public tool schema."""


def invoke(service, token, name, args, *, checks=None):
    """Both transports accept only evidence arguments, never a delegated identity."""
    if not isinstance(args, dict) or not isinstance(name, str):
        raise InvalidArguments
    if name in KNOWLEDGE and callable(getattr(service, "knowledge_request", None)):
        field = KNOWLEDGE[name][0]
        if args.keys() != ({field} if field else set()):
            raise InvalidArguments
        if field:
            value = args[field]
            if not isinstance(value, str) or not value.strip() or len(value) > 1024:
                raise InvalidArguments
            try:
                value.encode("utf-8")
            except UnicodeError:
                raise InvalidArguments from None
        if checks is None:
            return service.knowledge_request(token, name, args.get(field))
        try:
            result = service.knowledge_request(token, name, args.get(field), before_send=checks.append)
            if len(checks) != 1 or not callable(checks[0]):
                raise PermissionError
            return result
        except Exception:
            raise PermissionError from None
    if name not in ("search", "open"):
        raise InvalidArguments
    key = "query" if name == "search" else "anchor"
    value = args.get(key)
    if not isinstance(value, str) or not value.strip():
        raise InvalidArguments
    try:
        value.encode("utf-8")
    except UnicodeError:
        raise InvalidArguments from None
    if name == "search":
        mode = args.get("mode", "hybrid")
        if args.keys() - {"query", "mode"} or mode not in MODES:
            raise InvalidArguments
        return service.search(token, value, mode)
    if args.keys() != {"anchor"}:
        raise InvalidArguments
    try:
        return service.open(token, value)
    except (LookupError, ValueError, FileNotFoundError):
        raise PermissionError from None


def _call(service, token, params, checks):
    name = params.get("name")
    if params.keys() - {"name", "arguments", "_meta"}:
        raise InvalidArguments
    result = dict(invoke(service, token, name, params.get("arguments", {}), checks=checks))
    image = result.pop("image") if name == "open" else None
    content = [{"type": "text", "text": json.dumps(result, ensure_ascii=False)}]
    if image is not None:
        content.append({"type": "image", "mimeType": "image/png", "data": image})
    return {"content": content, "structuredContent": result}


def _error(code, message, request_id=None):
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def _unavailable(request_id):
    return {"jsonrpc": "2.0", "id": request_id, "result": {
        "isError": True, "content": [{"type": "text", "text": "Unavailable."}]}}


def _wire(reply):
    return json.dumps(reply, allow_nan=False).encode("utf-8") + b"\n"


class _Session:
    def __init__(self, service, token):
        self.service = service
        self.token = token
        self.state = "new"

    def respond(self, raw, *, encode=False):
        checks = []
        reply = self._dispatch(raw, checks)
        if reply is None:
            return None
        output = _wire(reply) if encode else reply
        try:
            for verify in checks:
                verify()
        except Exception:
            denied = _unavailable(reply["id"])
            return _wire(denied) if encode else denied
        return output

    def _dispatch(self, raw, checks):
        try:
            request = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            return _error(-32700, "Parse error")
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return _error(-32600, "Invalid request")
        method = request.get("method")
        if not isinstance(method, str):
            return _error(-32600, "Invalid request")
        params = request.get("params", {})
        if "id" not in request:
            if method == "notifications/initialized" and self.state == "starting":
                self.state = "ready"
            return None
        request_id = request["id"]
        if type(request_id) not in (str, int):
            return _error(-32600, "Invalid request")
        if not isinstance(params, dict):
            return _error(-32602, "Invalid params", request_id)
        if method == "initialize" and self.state == "new":
            if not isinstance(params.get("protocolVersion"), str):
                return _error(-32602, "Invalid params", request_id)
            self.state = "starting"
            result = {
                "protocolVersion": PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "craft-universe", "version": __version__},
            }
        elif method == "ping":
            result = {}
        elif self.state != "ready":
            return _error(-32002, "Server not initialized", request_id)
        elif method == "tools/list":
            result = {"tools": tools_for(self.service)}
        elif method == "tools/call":
            try:
                result = _call(self.service, self.token, params, checks)
            except InvalidArguments:
                return _error(-32602, "Invalid params", request_id)
            except PermissionError:
                return _unavailable(request_id)
            except Exception:
                return _error(-32603, "Request failed", request_id)
        else:
            return _error(-32601, "Method not found", request_id)
        return {"jsonrpc": "2.0", "id": request_id, "result": result}


def run(service, token):
    """Serve one session. Only protocol messages may reach standard output."""
    session = _Session(service, token)
    for raw in sys.stdin.buffer:
        reply = session.respond(raw, encode=True)
        if reply is not None:
            sys.stdout.buffer.write(reply)
            sys.stdout.buffer.flush()
