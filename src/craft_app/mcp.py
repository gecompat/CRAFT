"""A single-user MCP server over UTF-8, newline-delimited JSON-RPC."""

import json
import secrets
import sys
from collections import deque
from contextlib import contextmanager
from threading import Lock
from time import monotonic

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


def invoke(service, token, name, args, *, checks=None, touch_activity=True):
    """Dispatch evidence arguments. Activity policy comes from the trusted caller."""
    if type(touch_activity) is not bool:
        raise TypeError("touch_activity must be a boolean")
    if not isinstance(args, dict) or not isinstance(name, str):
        raise InvalidArguments
    if name in KNOWLEDGE and callable(getattr(service, "knowledge_request", None)):
        if not touch_activity:
            raise InvalidArguments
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
    activity = {} if touch_activity else {"touch_activity": False}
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
        return service.search(token, value, mode, **activity)
    if args.keys() != {"anchor"}:
        raise InvalidArguments
    try:
        return service.open(token, value, **activity)
    except (LookupError, ValueError, FileNotFoundError):
        raise PermissionError from None


def _tool_result(name, result):
    result = dict(result)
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


class _Diagnostics:
    def __init__(self):
        self._events = deque(maxlen=128)
        self._lock = Lock()

    def _expire(self, now):
        while self._events and now - self._events[0][0] >= 600:
            self._events.popleft()

    def append(self, event):
        with self._lock:
            now = monotonic()
            self._expire(now)
            self._events.append((now, event))

    def snapshot(self):
        with self._lock:
            self._expire(monotonic())
            return tuple(event.copy() for _, event in self._events)


_METHODS = ("initialize", "ping", "tools/list", "tools/call", "notifications/initialized")
_TOOLS = ("search", "open", *KNOWLEDGE)
_UNKNOWN = "Cause undetermined."
_PARTIAL = "Search returned partial results."


class _Session:
    def __init__(self, service, token, *, diagnostic_sink=None):
        self.service = service
        self.token = token
        self.state = "new"
        self._diagnostics = _Diagnostics()
        self._diagnostic_sink = diagnostic_sink

    def diagnostics(self):
        """Return safe events to a trusted caller holding this session."""
        return self._diagnostics.snapshot()

    def _record(self, operation, component, category, cause, message, *, code=None):
        try:
            event = dict(reference=secrets.token_hex(16), operation=operation,
                         component=component, category=category, cause=cause,
                         message=message, code=code)
            self._diagnostics.append(event)
            if self._diagnostic_sink is not None:
                self._diagnostic_sink(event.copy())
        except Exception:
            # The outcome of a call is independent of diagnostic availability.
            pass

    def _failure(self, code, message, request_id=None, *, operation="request",
                 component="mcp", category, cause):
        self._record(operation, component, category, cause, message, code=code)
        return _error(code, message, request_id)

    def _denial(self, request_id, operation, component, cause=_UNKNOWN):
        self._record(operation, component, "unavailable", cause, "Unavailable.")
        return _unavailable(request_id)

    def respond(self, raw, *, encode=False):
        checks = []
        reply, operation = self._dispatch(raw, checks)
        if reply is None:
            return None
        encoding_failed = False
        try:
            output = _wire(reply) if encode else reply
        except (ValueError, TypeError, RecursionError):
            encoding_failed = True
        try:
            for verify in checks:
                verify()
        except Exception:
            denied = self._denial(
                reply["id"], operation, "mcp.delivery",
                "The final access check did not confirm delivery. " + _UNKNOWN)
            return _wire(denied) if encode else denied
        if encoding_failed:
            failure = self._failure(
                -32603, "Request failed", reply["id"], operation=operation,
                component="mcp.response", category="encoding",
                cause="The reply could not be encoded as JSON-RPC.")
            return _wire(failure)
        result = reply.get("result", {}).get("structuredContent", {})
        if operation == "search" and result.get("partial") is True:
            self._record(operation, "evidence", "partial", _UNKNOWN, _PARTIAL)
        return output

    def _dispatch(self, raw, checks):
        try:
            request = json.loads(raw.decode("utf-8"))
        except (ValueError, RecursionError):
            return self._failure(-32700, "Parse error", category="input",
                                 cause="The input could not be read as JSON."), "request"
        if not isinstance(request, dict) or request.get("jsonrpc") != "2.0":
            return self._failure(-32600, "Invalid request", category="input",
                                 cause="The request envelope is invalid."), "request"
        method = request.get("method")
        if not isinstance(method, str):
            return self._failure(-32600, "Invalid request", category="input",
                                 cause="The method is not a string."), "request"
        operation = method if method in _METHODS else "request"
        params = request.get("params", {})
        if "id" not in request:
            if method == "notifications/initialized" and self.state == "starting":
                self.state = "ready"
            return None, operation
        request_id = request["id"]
        if type(request_id) not in (str, int):
            return self._failure(-32600, "Invalid request", operation=operation, category="input",
                                 cause="The request ID does not have a supported type."), operation
        if not isinstance(params, dict):
            return self._failure(-32602, "Invalid params", request_id, operation=operation,
                                 category="input", cause="The params field is not an object."), operation
        if method == "initialize" and self.state == "new":
            if not isinstance(params.get("protocolVersion"), str):
                return self._failure(
                    -32602, "Invalid params", request_id, operation=operation,
                    category="input", cause="A string protocol version is required."), operation
            self.state = "starting"
            result = {
                "protocolVersion": PROTOCOL,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "craft-universe", "version": __version__},
            }
        elif method == "ping":
            result = {}
        elif self.state != "ready":
            return self._failure(-32002, "Server not initialized", request_id, operation=operation,
                                 category="sequence", cause="Initialization is incomplete."), operation
        elif method == "tools/list":
            try:
                result = {"tools": tools_for(self.service)}
            except Exception:
                return self._failure(-32603, "Request failed", request_id, operation=operation,
                                     category="failed", cause=_UNKNOWN), operation
        elif method == "tools/call":
            name = params.get("name")
            operation = name if isinstance(name, str) and name in _TOOLS else operation
            return self._tool_reply(params, checks, operation, request_id), operation
        else:
            return self._failure(-32601, "Method not found", request_id, operation=operation,
                                 category="routing", cause="No method matched in this session."), operation
        return {"jsonrpc": "2.0", "id": request_id, "result": result}, operation

    def _tool_reply(self, params, checks, operation, request_id):
        component = "knowledge" if operation in KNOWLEDGE else "evidence"
        name = params.get("name")
        try:
            if params.keys() - {"name", "arguments", "_meta"}:
                raise InvalidArguments
            result = invoke(self.service, self.token, name, params.get("arguments", {}), checks=checks)
        except InvalidArguments:
            return self._failure(-32602, "Invalid params", request_id, operation=operation,
                                 category="input", cause="Arguments did not match a supported tool.")
        except PermissionError:
            return self._denial(request_id, operation, component)
        except TimeoutError:
            return self._failure(-32603, "Request failed", request_id, operation=operation,
                                 component=component, category="timeout", cause="The tool call timed out.")
        except Exception:
            return self._failure(-32603, "Request failed", request_id, operation=operation,
                                 component=component, category="failed", cause=_UNKNOWN)
        try:
            result = _tool_result(name, result)
        except Exception:
            return self._failure(-32603, "Request failed", request_id, operation=operation,
                                 component="mcp.response", category="encoding",
                                 cause="The tool result could not be formatted for delivery.")
        return {"jsonrpc": "2.0", "id": request_id, "result": result}


class _StdioFailure(Exception):
    """A fixed exit message used by the local CLI."""


_INPUT_FAILED = "MCP input could not be read. The session ended. Check the client connection before reconnecting."
_OUTPUT_FAILED = (
    "MCP reply delivery could not be confirmed. The session ended. Check the connection before starting a new request."
)


@contextmanager
def _stream_operation(session, operation, *, cli):
    try:
        yield
    except OSError as error:
        message = _INPUT_FAILED if operation == "read" else _OUTPUT_FAILED
        cause = "The stream reported a broken pipe." if isinstance(error, BrokenPipeError) else _UNKNOWN
        session._record(operation, "mcp.stdio", "transport", cause, message)
        if cli:
            raise _StdioFailure(message) from None
        raise


def _serve_stdio(session, *, cli=False):
    with _stream_operation(session, "read", cli=cli):
        requests = iter(sys.stdin.buffer)
    while True:
        with _stream_operation(session, "read", cli=cli):
            raw = next(requests, None)
        if raw is None:
            return
        reply = session.respond(raw, encode=True)
        if reply is None:
            continue
        with _stream_operation(session, "write", cli=cli):
            output = sys.stdout.buffer
            if cli:
                # The interpreter must have no buffered reply to flush again on exit.
                output = getattr(output, "raw", output)
            remaining = memoryview(reply)
            while remaining:
                written = output.write(remaining)
                if written is None or not 0 < written <= len(remaining):
                    raise OSError("MCP reply write made no progress.")
                remaining = remaining[written:]
        with _stream_operation(session, "flush", cli=cli):
            output.flush()


def _run_cli(service, token):
    _serve_stdio(_Session(service, token), cli=True)


def run(service, token, *, diagnostic_sink=None):
    """Serve until EOF or propagate the original terminal I/O error to the host."""
    _serve_stdio(_Session(service, token, diagnostic_sink=diagnostic_sink))
