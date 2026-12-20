"""Reference client for the search and open MCP tools."""

import json
import subprocess
from concurrent.futures import ThreadPoolExecutor

from . import __version__ as VERSION

PROTOCOL = "2025-11-25"


def run(command, query, mode="hybrid", *, env=None, anchor=None):
    """Launch a server, search, then open the requested anchor or the first hit."""
    with ThreadPoolExecutor(max_workers=1) as reader, subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL, env=env,
    ) as process:

        def request(number, method, params):
            message = {"jsonrpc": "2.0", "method": method, "params": params}
            if number is not None:
                message["id"] = number
            process.stdin.write(json.dumps(message, ensure_ascii=False).encode("utf-8") + b"\n")
            process.stdin.flush()
            if number is None:
                return None
            line = reader.submit(process.stdout.readline).result(timeout=30)
            if not line:
                raise RuntimeError("Server closed the connection.")
            reply = json.loads(line.decode("utf-8"))
            if (reply.get("jsonrpc") != "2.0" or reply.get("id") != number
                    or "result" not in reply):
                raise RuntimeError("Invalid response or server error.")
            result = reply["result"]
            if result.get("isError"):
                raise PermissionError("Unavailable.")
            return result

        try:
            hello = request(1, "initialize", {
                "protocolVersion": PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "craft-probe", "version": VERSION},
            })
            if hello["protocolVersion"] != PROTOCOL or "tools" not in hello["capabilities"]:
                raise RuntimeError("Unsupported protocol or capabilities.")
            request(None, "notifications/initialized", {})
            names = [tool["name"] for tool in request(2, "tools/list", {})["tools"]]
            if not {"search", "open"}.issubset(names):
                raise RuntimeError("Missing evidence tools.")
            search = request(3, "tools/call", {
                "name": "search", "arguments": {"query": query, "mode": mode},
            })["structuredContent"]
            if anchor is None and search["hits"]:
                anchor = search["hits"][0]["anchor"]
            opened = None
            if anchor is not None:
                result = request(4, "tools/call", {
                    "name": "open", "arguments": {"anchor": anchor},
                })
                opened = result["structuredContent"]
                images = [item["data"] for item in result["content"]
                          if item["type"] == "image" and item["mimeType"] == "image/png"]
                if len(images) != 1:
                    raise RuntimeError("Expected one page image.")
                opened["image"] = images[0]
            return {"protocol": PROTOCOL, "tools": names, "search": search, "opened": opened}
        finally:
            process.stdin.close()
            try:
                process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait()
