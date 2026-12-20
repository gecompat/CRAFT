"""Measure hybrid searches over local HTTP and MCP with synthetic access scopes."""

import json
import statistics
import subprocess
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, contextmanager
from http.client import HTTPConnection

from . import portal, probe

_QUERY = {"query": "Einlassventil", "mode": "hybrid"}
_EXPECTED = {"U": {"Nord", "Süd"}, "V": {"Süd"}}
_LIMIT = 60


@contextmanager
def _http(service, token):
    with portal.serve(service, token) as server:
        host, port = server.server_address
        thread = threading.Thread(target=server.serve_forever, args=(0.05,))
        thread.start()

        def search():
            connection = HTTPConnection(host, port, timeout=_LIMIT)
            try:
                connection.request("POST", "/search", json.dumps(_QUERY), {
                    "Origin": f"http://{host}:{port}",
                    "Content-Type": "application/json",
                    "Authorization": "Bearer " + token,
                })
                reply = connection.getresponse()
                if reply.status == 403:
                    raise PermissionError("Access denied")
                if reply.status != 200:
                    raise RuntimeError("HTTP search failed.")
                return json.loads(reply.read())
            finally:
                connection.close()

        try:
            yield search
        finally:
            server.shutdown()
            thread.join()


@contextmanager
def _mcp(command, env, token):
    """Keep one initialized server per user, without passing secrets in argv."""
    with ThreadPoolExecutor(max_workers=1) as reader, subprocess.Popen(
        command, env={**env, "CRAFT_TOKEN": token},
        stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
    ) as process:
        sequence = 0

        def request(method, params, *, notify=False):
            nonlocal sequence
            message = {"jsonrpc": "2.0", "method": method, "params": params}
            if not notify:
                sequence += 1
                message["id"] = sequence
            process.stdin.write(json.dumps(message).encode("utf-8") + b"\n")
            process.stdin.flush()
            if notify:
                return
            raw = reader.submit(process.stdout.readline).result(timeout=_LIMIT)
            if not raw:
                raise RuntimeError("MCP server disconnected.")
            reply = json.loads(raw.decode("utf-8"))
            if (reply.get("jsonrpc") != "2.0" or reply.get("id") != sequence
                    or "result" not in reply or reply["result"].get("isError")):
                raise RuntimeError("MCP request failed.")
            return reply["result"]

        def search():
            return request("tools/call", {
                "name": "search", "arguments": _QUERY,
            })["structuredContent"]

        try:
            hello = request("initialize", {
                "protocolVersion": probe.PROTOCOL,
                "capabilities": {},
                "clientInfo": {"name": "craft-load-check", "version": probe.VERSION},
            })
            if hello["protocolVersion"] != probe.PROTOCOL:
                raise RuntimeError("Unsupported MCP revision.")
            request("notifications/initialized", {}, notify=True)
            if "search" not in {item["name"] for item in request("tools/list", {})["tools"]}:
                raise RuntimeError("Search tool is unavailable.")
            yield search
        finally:
            try:
                process.stdin.close()
                process.wait(timeout=3)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                process.kill()
                process.wait()


def _timed(search, role):
    start = time.perf_counter()
    result = search()
    elapsed = time.perf_counter() - start
    if elapsed > _LIMIT:
        raise TimeoutError("Search exceeded the 60 second limit.")
    if {hit["document"] for hit in result["hits"]} != _EXPECTED[role]:
        raise AssertionError("Unexpected search access scope.")
    return elapsed


def _background(service, ready):
    try:
        with service.governor.slot(
            "load-" + uuid.uuid4().hex, kind="background", allowed=lambda: True, timeout=_LIMIT
        ):
            ready.set()
            time.sleep(1)
    finally:
        # Unblock the caller on admission failure as well.
        ready.set()


def measure(service, tokens: dict, command: list[str], env: dict):
    """Report first search separately, then ten paired requests per transport.

    The first search warms the shared corpus after transport initialization.
    Median and maximum include contention with a one-second background job.
    """
    if tokens["U"] == tokens["V"]:
        raise ValueError("Two distinct test identities are required.")
    with ExitStack() as stack:
        clients = {"http": {}, "mcp": {}}
        for role in _EXPECTED:
            clients["http"][role] = stack.enter_context(_http(service, tokens[role]))
            clients["mcp"][role] = stack.enter_context(_mcp(command, env, tokens[role]))
        with ThreadPoolExecutor(max_workers=3) as pool:
            def pair(role):
                pending = {key: pool.submit(_timed, group[role], role)
                           for key, group in clients.items()}
                return {key: job.result(timeout=_LIMIT) for key, job in pending.items()}

            cold = pair("U")
            ready = threading.Event()
            holder = pool.submit(_background, service, ready)
            if not ready.wait(_LIMIT):
                raise TimeoutError("Background job did not start.")
            if holder.done():
                holder.result()
                raise RuntimeError("Background job ended before the first search.")
            samples = [pair(role) for role in ("V", "U") * 5]
            holder.result(timeout=_LIMIT)
        return {
            key: {
                "cold_s": cold[key],
                "count": len(samples),
                "median_s": statistics.median(sample[key] for sample in samples),
                "max_s": max(sample[key] for sample in samples),
            }
            for key in clients
        }
