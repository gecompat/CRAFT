"""End-to-end client checks against the synthetic workshop corpus."""

import base64
import json
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from io import BytesIO
from threading import Thread

from PIL import Image

from . import portal, probe


_NORTH = ("NORD-417", "exact", "Nord", 2)
_SOUTH = ("SUED-417", "exact", "Süd", 1)
_CASES = {
    "U": (
        _NORTH,
        _SOUTH,
        ("Ventilprüfung erfolgreich", "exact", "Nord", 1),
        ("Was stoppt im Norden bei Minusgraden den Zufluss?", "semantic", "Nord", 2),
        ("Was geschieht im Süden bei Minusgraden mit dem Zufluss?", "semantic", "Süd", 1),
    ),
    "V": (_SOUTH,),
}


def _require(condition, message):
    if not condition:
        raise AssertionError(message)


@contextmanager
def _portal(service, token):
    with portal.serve(service, token) as server:
        thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05})
        thread.start()
        try:
            yield server.server_port
        finally:
            server.shutdown()
            thread.join()


def _post(port, token, path, body):
    # Connect directly. Never follow redirects or use a system proxy.
    with closing(HTTPConnection("127.0.0.1", port, timeout=30)) as client:
        client.request("POST", path, json.dumps(body).encode("utf-8"), {
            "Content-Type": "application/json",
            "Origin": f"http://127.0.0.1:{port}",
            "Authorization": "Bearer " + token,
        })
        with client.getresponse() as response:
            if response.status == 403:
                raise PermissionError("Unavailable.")
            _require(response.status == 200, f"Unexpected response to {path}: {response.status}")
            return json.load(response)


def _check_hit(case, search, opened, user):
    query, _, document, number = case
    _require(search["partial"] is False, "Unexpected partial search")
    hits = search["hits"]
    _require(hits, f"Missing result for {query}")
    if user == "V":
        _require(all(hit["document"] == "Süd" for hit in hits), "Unexpected restricted result")
    top = hits[0]
    _require((top["document"], top["page"]) == (document, number), f"Wrong top hit for {query}")
    for field in ("anchor", "text", "revision"):
        _require(isinstance(top[field], str) and top[field].strip(), f"Missing hit field {field}")
    for field in ("document", "revision", "page", "text"):
        _require(top[field] == opened[field], f"Opened page differs from hit in {field}")
    _require(opened.get("anchor", top["anchor"]) == top["anchor"], "Unexpected anchor")
    raw = base64.b64decode(opened["image"], validate=True)
    with Image.open(BytesIO(raw), formats=["PNG"]) as image:
        image.load()
        _require(image.width > 0 and image.height > 0, "Empty source image")
    return top["anchor"]


def _exercise(client):
    counts = {"searches": 0, "opened": 0, "denied_searches": 0, "denied_opens": 0}
    north_anchor = None
    for user, cases in _CASES.items():
        with client(user) as request:
            for case in cases:
                query, mode, _, _ = case
                search, opened = request(query, mode)
                anchor = _check_hit(case, search, opened, user)
                counts["searches"] += 1
                counts["opened"] += 1
                if case == _NORTH:
                    north_anchor = anchor
            if user == "V":
                search, opened = request(*_NORTH[:2])
                _require(search["partial"] is False and search["hits"] == [] and opened is None,
                         "A restricted search must return an empty result")
                counts["searches"] += 1
                counts["denied_searches"] += 1
                _require(north_anchor, "Missing source anchor for the access check")
                try:
                    # Use a known accessible query for the probe's preliminary search.
                    request(*_SOUTH[:2], anchor=north_anchor)
                except PermissionError:
                    counts["denied_opens"] += 1
                else:
                    raise AssertionError("Opening a restricted anchor must fail")
    return counts


def _browser_checks(service, tokens):
    from playwright.sync_api import expect, sync_playwright

    counts = {"searches": 0, "opened": 0, "denied_searches": 0}
    with sync_playwright() as playwright:
        with playwright.chromium.launch(channel="msedge", headless=True) as browser:
            for user, cases in _CASES.items():
                with _portal(service, tokens[user]) as port, browser.new_context() as context:
                    origin = f"http://127.0.0.1:{port}"
                    context.route("**/*", lambda route: (
                        route.continue_() if route.request.url.startswith(origin + "/")
                        else route.abort()
                    ))
                    page = context.new_page()
                    page.goto(origin + "/")
                    try:
                        page.locator("#token").fill(tokens[user])
                    except Exception:
                        raise RuntimeError("Could not fill the access field") from None
                    for query, mode, document, number in cases:
                        page.locator("fieldset").get_by_text(mode.title(), exact=True).click()
                        page.locator("#query").fill(query)
                        page.locator("#submit").click()
                        first = page.locator("#hits .hit").first
                        expect(first.locator("b")).to_have_text(document, timeout=30000)
                        metadata = first.locator(".metadata").inner_text()
                        _require(metadata.endswith(f" · Page {number}"), "Wrong page in portal")
                        counts["searches"] += 1
                        first.click()
                        expect(page.locator("#evidence h2")).to_have_text(document, timeout=30000)
                        expect(page.locator("#evidence .metadata")).to_have_text(metadata)
                        text = first.locator("span").last.text_content()
                        expect(page.locator("#pageText")).to_have_text(text)
                        page.wait_for_function(
                            "() => document.querySelector('#evidence img')?.naturalWidth > 0"
                        )
                        counts["opened"] += 1
                    if user == "V":
                        page.locator("fieldset").get_by_text("Exact", exact=True).click()
                        page.locator("#query").fill(_NORTH[0])
                        page.locator("#submit").click()
                        expect(page.locator("#status")).to_contain_text("No results", timeout=30000)
                        expect(page.locator("#hits .hit")).to_have_count(0)
                        expect(page.locator("#evidence img")).to_have_count(0)
                        counts["searches"] += 1
                        counts["denied_searches"] += 1
                    page.locator("#clear").click()
                    expect(page.locator("#hits .hit")).to_have_count(0)
                    expect(page.locator("#evidence img")).to_have_count(0)
    return counts


def verify(service, tokens, command, env, *, browser=False):
    """Check HTTP and MCP clients, optionally driving the portal in headless Edge."""
    @contextmanager
    def http_client(user):
        token = tokens[user]
        with _portal(service, token) as port:
            def request(query, mode, anchor=None):
                if anchor is not None:
                    return None, _post(port, token, "/open", {"anchor": anchor})
                result = _post(port, token, "/search", {"query": query, "mode": mode})
                if not result["hits"]:
                    return result, None
                top = result["hits"][0]
                return result, _post(port, token, "/open", {"anchor": top["anchor"]})
            yield request

    @contextmanager
    def mcp_client(user):
        def request(query, mode, anchor=None):
            result = probe.run(command, query, mode, env={**env, "CRAFT_TOKEN": tokens[user]},
                               anchor=anchor)
            return result["search"], result["opened"]
        yield request

    return {
        "portal": _exercise(http_client),
        "mcp": _exercise(mcp_client),
        "browser": _browser_checks(service, tokens) if browser else None,
    }
