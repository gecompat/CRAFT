"""Reference client for the search and open MCP tools."""

import json
import subprocess
from concurrent.futures import Future
from concurrent.futures import TimeoutError as ReplyTimeout
from io import BufferedReader
from threading import Thread

from . import __version__ as VERSION

PROTOCOL = "2025-11-25"
_REPLY_TIMEOUT = 30
_EXIT_TIMEOUT = 3


def _read_line(stream):
    reply = Future()

    def read():
        try:
            reply.set_result(stream.readline())
        except OSError as exc:
            reply.set_exception(exc)

    # A daemon reader lets the caller return if a failed kill leaves the pipe open.
    Thread(target=read, daemon=True).start()
    return reply


def _close(stream):
    try:
        stream.close()
    except OSError:
        pass


def _stop(process):
    _close(process.stdin)
    try:
        process.wait(timeout=_EXIT_TIMEOUT)
        return True
    except (OSError, subprocess.TimeoutExpired):
        pass
    try:
        process.kill()
    except OSError:
        pass
    try:
        process.wait(timeout=_EXIT_TIMEOUT)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return True


def run(command, query, mode="hybrid", *, env=None, anchor=None):
    """Search and optionally open a page through a local MCP child, without retries."""
    try:
        # Leave writes unbuffered so closing stdin cannot flush a failed request again.
        process = subprocess.Popen(
            command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, env=env, bufsize=0,
        )
    except OSError as exc:
        # A local permission failure is distinct from an evidence access denial.
        error = FileNotFoundError if isinstance(exc, FileNotFoundError) else OSError
        raise error(
            "The local MCP server could not be launched. No session was started. "
            "Check the local server command and installation before retrying."
        ) from None

    # Bound process waits explicitly and close stdout after any pending read ends.
    stdout = BufferedReader(process.stdout)
    pending = None
    operation = None

    def disconnected():
        if operation is None:
            return ("The local MCP connection ended before the session was ready. "
                    "Ask the operator to check the local server before retrying.")
        return (f"The local MCP connection ended during {operation}. "
                "Request delivery is unknown. Check the local server before submitting a new request.")

    def invalid_reply():
        if operation is None:
            return ("The local MCP session could not be established. The server response was incompatible. "
                    "Check the local server version and configuration before retrying.")
        progress = "A search response was received. " if operation == "page opening" else ""
        return (f"The local MCP server returned an unusable response during {operation}. "
                f"{progress}Check the local server before submitting a new request.")

    def request(number, method, params):
        nonlocal pending
        message = {"jsonrpc": "2.0", "method": method, "params": params}
        if number is not None:
            message["id"] = number
        data = memoryview(json.dumps(message, ensure_ascii=False).encode("utf-8") + b"\n")
        try:
            while data:
                written = process.stdin.write(data)
                if not written:
                    raise OSError
                data = data[written:]
        except OSError as exc:
            error = BrokenPipeError if isinstance(exc, BrokenPipeError) else OSError
            raise error(disconnected()) from None
        if number is None:
            return None

        pending = _read_line(stdout)
        try:
            line = pending.result(timeout=_REPLY_TIMEOUT)
        except ReplyTimeout:
            if operation is None:
                raise ReplyTimeout(
                    "The local MCP server did not respond before the session was ready. "
                    "Check the local server before retrying."
                ) from None
            raise ReplyTimeout(
                f"The local MCP response timed out during {operation}. "
                "Request delivery is unknown. Check the local server before submitting a new request."
            ) from None
        except OSError:
            raise OSError(disconnected()) from None
        pending = None
        if not line:
            raise RuntimeError(disconnected())
        try:
            reply = json.loads(line.decode("utf-8"))
        except (UnicodeError, ValueError):
            raise RuntimeError(invalid_reply()) from None
        if (not isinstance(reply, dict) or reply.get("jsonrpc") != "2.0"
                or reply.get("id") != number or not isinstance(reply.get("result"), dict)):
            raise RuntimeError(invalid_reply())
        result = reply["result"]
        if "isError" in result and type(result["isError"]) is not bool:
            raise RuntimeError(invalid_reply())
        if result.get("isError") is True:
            raise PermissionError("Unavailable.")
        return result

    try:
        hello = request(1, "initialize", {
            "protocolVersion": PROTOCOL,
            "capabilities": {},
            "clientInfo": {"name": "craft-probe", "version": VERSION},
        })
        capabilities = hello.get("capabilities")
        if (hello.get("protocolVersion") != PROTOCOL
                or not isinstance(capabilities, dict) or "tools" not in capabilities):
            raise RuntimeError(invalid_reply())
        request(None, "notifications/initialized", {})
        tools = request(2, "tools/list", {}).get("tools")
        if not isinstance(tools, list) or not all(
            isinstance(tool, dict) and isinstance(tool.get("name"), str) for tool in tools
        ):
            raise RuntimeError(invalid_reply())
        names = [tool["name"] for tool in tools]
        if not {"search", "open"}.issubset(names):
            raise RuntimeError(invalid_reply())
        operation = "search"
        search = request(3, "tools/call", {
            "name": "search", "arguments": {"query": query, "mode": mode},
        }).get("structuredContent")
        hits = search.get("hits") if isinstance(search, dict) else None
        if not isinstance(hits, list) or not all(isinstance(hit, dict) for hit in hits):
            raise RuntimeError(invalid_reply())
        if anchor is None and hits:
            anchor = hits[0].get("anchor")
            if not isinstance(anchor, str) or not anchor.strip():
                raise RuntimeError(invalid_reply())
            try:
                anchor.encode("utf-8")
            except UnicodeError:
                raise RuntimeError(invalid_reply()) from None
        opened = None
        if anchor is not None:
            operation = "page opening"
            result = request(4, "tools/call", {
                "name": "open", "arguments": {"anchor": anchor},
            })
            opened, content = result.get("structuredContent"), result.get("content")
            if (not isinstance(opened, dict) or not isinstance(content, list)
                    or not all(isinstance(item, dict) and isinstance(item.get("type"), str) for item in content)):
                raise RuntimeError(invalid_reply())
            images = [item.get("data") for item in content
                      if item["type"] == "image" and item.get("mimeType") == "image/png"]
            if len(images) != 1 or not isinstance(images[0], str) or not images[0].strip():
                raise RuntimeError(invalid_reply())
            opened["image"] = images[0]
    finally:
        stopped = _stop(process)
        if pending is None:
            _close(stdout)
        else:
            pending.add_done_callback(lambda _: _close(stdout))

    if not stopped:
        raise RuntimeError(
            "The MCP response arrived, but the client could not confirm that the local server stopped. "
            "Ask the operator to check the local server before starting another session."
        )
    return {"protocol": PROTOCOL, "tools": names, "search": search, "opened": opened}
