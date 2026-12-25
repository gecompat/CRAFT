"""Preview a local CRAFT installation from approved files."""

import argparse
import errno
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import os
import re
from pathlib import Path
from secrets import token_hex, token_urlsafe
from socketserver import TCPServer
import sys
from threading import Thread
from typing import NamedTuple
import webbrowser

from craft_shared import network

from ._installer_packages import InstallationError
from ._installer_preflight import preflight, _preflight_inventory
from ._preview_inputs import BoundLocation, BoundPackages, InputChanged


_LOOPBACK = "127.0.0.1"
_DEFAULT_PORT = 8181
_POLICY = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
           "base-uri 'none'; frame-ancestors 'none'")
_STOPPED = """<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CRAFT preview closed</title>
<main><h1>Preview closed</h1>
<p>You can close this tab. To start another preview, use the local launcher.</p>
</main></html>"""


class _Issue(NamedTuple):
    component: str
    category: str
    cause: str
    message: str


_UNKNOWN = "Cause undetermined."
_PACKAGE_INPUT = _Issue(
    "Offline package verifier", "Input unavailable", "An approved input could not be read.",
    "Check that the approved manifest and wheels are present and readable, then try again.",
)
_PACKAGE_CHANGED = _Issue(
    "Offline package verifier", "Selection changed",
    "The approved inputs no longer match the launcher selection.",
    "Reopen the preview with the approved manifest and wheels.",
)
_PACKAGE_REJECTIONS = {
    "Preflight needs an interpreter with an ensurepip bundle.": (
        "Python prerequisite missing", "The target interpreter has no ensurepip bundle.",
        "Use the target Python with ensurepip and run the preview again.",
    ),
    "Expected a complete approved release manifest.": (
        "Invalid manifest", "The verifier rejected the manifest structure.",
        "Select the complete approved release manifest in the launcher and try again.",
    ),
    "Wheel checksum mismatch. Verify the approved source.": (
        "Integrity check failed", "A wheel did not match its approved SHA-256 digest.",
        "Wheel checksum mismatch. Verify the approved source and try again.",
    ),
    "Wheel is incompatible with this Python platform.": (
        "Platform mismatch", "A wheel does not support the target platform.",
        "Supply the approved wheels for this platform and try again.",
    ),
    "Wheel requires a different Python version.": (
        "Python version mismatch", "A wheel requires a different Python version.",
        "Check the target Python version and the approved bundle, then try again.",
    ),
    "An active dependency wheel is missing from the manifest.": (
        "Dependency missing", "A needed dependency is absent from the approved manifest.",
        "Use a complete approved bundle for the target Python and try again.",
    ),
}


def _check_packages(wheelhouse, manifest, *, bound=None):
    try:
        inventory = (preflight(wheelhouse, manifest) if bound is None
                     else _preflight_inventory(wheelhouse, bound.inventory))
    except InstallationError as exc:
        # Match only known, fixed verifier messages. No exception text is displayed.
        reason = exc.args[0] if len(exc.args) == 1 and type(exc.args[0]) is str else ""
        if reason in _PACKAGE_REJECTIONS:
            return _Issue("Offline package verifier", *_PACKAGE_REJECTIONS[reason])
        if reason == "Required wheel absent. Restore the approved wheelhouse.":
            return _PACKAGE_INPUT
        return _Issue("Offline package verifier", "Package check rejected", _UNKNOWN,
                      "The approved bundle did not pass the offline check. Cause undetermined. "
                      "Verify the manifest, wheel inventory and Python requirements, then try again.")
    except (json.JSONDecodeError, UnicodeError):
        return _Issue("Offline package verifier", "Invalid package metadata",
                      "The verifier could not decode a package input.",
                      "Check the approved UTF-8 manifest and wheel metadata, then try again.")
    except OSError:
        return _PACKAGE_INPUT
    except Exception:
        return _Issue("Offline package verifier", "Check incomplete", _UNKNOWN,
                      "The package check could not be completed. Cause undetermined. "
                      "Check the approved files and Python with ensurepip, then try again.")
    return f"Passed. Release {inventory['release']}, {inventory['wheel_count']} wheels."


def _location_problem(error):
    changed = isinstance(error, InputChanged)
    cause = error.args[0] if isinstance(error, InstallationError) else _UNKNOWN
    return _Issue("Installation location", "Location changed" if changed else "Location unavailable",
                  cause, "Choose an unused local location and reopen the preview.")


def _check_location(server):
    if server.location is None or isinstance(server.location, _Issue):
        return server.location
    try:
        server.location.verify()
    except (InstallationError, OSError, ValueError) as error:
        server.location = _location_problem(error)
        return server.location
    if os.name == "nt":
        return ("Checked. The target was unused and its parent path matched the launcher selection. "
                "Verify Windows folder permissions before installation.")
    return ("Checked. The target was unused and its parent path matched the selection. "
            "The parent directory is owned by the current operator and excludes group and other access.")


def _verify_bound_packages(server):
    if isinstance(server.bound_packages, BoundPackages):
        try:
            server.bound_packages.verify()
        except (InstallationError, OSError, ValueError):
            server.bound_packages = _PACKAGE_CHANGED
    return server.bound_packages


def _check_port(port):
    config = {"schema": 1, "services": [{"name": "portal", "bind": _LOOPBACK, "port": port}]}
    try:
        network.preflight(network.validate(config))
    except network.NetworkError as exc:
        cause = exc.__context__
        if isinstance(cause, OSError):
            if cause.errno == errno.EADDRINUSE:
                return _Issue("Local network preflight", "Binding conflict",
                              "The operating system reported that the port is in use.",
                              "The selected port is in use. Choose another port and recheck.")
            if cause.errno in (errno.EACCES, getattr(errno, "WSAEACCES", errno.EACCES)):
                return _Issue("Local network preflight", "Binding denied",
                              "The operating system denied the bind. Cause undetermined.",
                              "Check port permissions or choose another port and recheck.")
        return _Issue("Local network preflight", "Binding unavailable", _UNKNOWN,
                      "The port could not be verified. Cause undetermined. "
                      "Check local networking or choose another port and recheck.")
    except Exception:
        return _Issue("Local network preflight", "Check incomplete", _UNKNOWN,
                      "The port check could not be completed. Cause undetermined. "
                      "Check local networking and try again.")
    return f"Passed. Local port {port} was available at the time of the check."


def _summary(check):
    return f"Blocked. {check.message}" if isinstance(check, _Issue) else check


def _diagnostic(issues):
    reference = token_hex(16)
    entries = []
    for issue in issues:
        component, category, cause, message = map(
            escape, (issue.component, issue.category, issue.cause, _summary(issue)))
        entries.append(f"<dt>{component}</dt><dd>{category}. {cause}<br>{message}</dd>")
    return (f'<details><summary>Local diagnosis</summary><p>Reference {reference}</p>'
            '<p>Operation: check the approved packages and local portal port. '
            'No installation was created and no port was reserved.</p>'
            f'<dl>{"".join(entries)}</dl></details>')


def _page(port, result=None, issues=(), *, submitted=False, location_selected=False, location=None):
    port_origin = "Port submitted for this check" if submitted else "Suggested by this preview"
    check_state = "The results below apply to this port." if submitted else "Run checks to test this port."
    location_scope = (
        "<dt>Installation location</dt><dd>Selected by the local launcher. Run checks to inspect it.</dd>"
        if location_selected and result is None else ""
    )
    results = ""
    if result is not None:
        packages, binding, next_step = map(escape, result)
        location_result = (f"<dt>Installation location</dt><dd>{escape(location)}</dd>"
                           if location is not None else "")
        diagnosis = ""
        if issues:
            try:
                diagnosis = _diagnostic(issues)
            except Exception:
                # The check outcome and its guidance survive failure of diagnosis.
                pass
        results = f"""<section aria-labelledby="results">
<h2 id="results">Preview results</h2>
<dl><dt>Offline packages</dt><dd>{packages}</dd>
<dt>Local network</dt><dd>{binding}</dd>{location_result}</dl>
<p>{next_step}</p>{diagnosis}</section>"""
    return f"""<!doctype html>
<html lang="en"><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>CRAFT installation preview</title>
<style>
body {{ font: 1rem/1.5 system-ui, sans-serif; margin: 0; color: #16222c; background: #f5f7f8; }}
main {{ max-width: 38rem; margin: 3rem auto; padding: 0 1.25rem 2rem; }}
form, section {{ padding: 1.25rem; background: white; border: 1px solid #bcc8cf; }}
input, button {{ font: inherit; margin: .25rem .4rem .25rem 0; padding: .35rem .5rem; }}
button {{ background: #104737; color: white; border: 1px solid #104737; }}
section {{ margin-top: 1rem; }} h2 {{ margin-top: 0; }} dt {{ font-weight: bold; }}
dd {{ margin: 0 0 .75rem; }}
details {{ overflow-wrap: anywhere; }}
</style>
<main><h1>CRAFT installation preview</h1>
<p>Check the supplied offline packages and a portal port on this device.
The preview creates no installation and does not reserve the portal port.</p>
<form method="post">
<label for="port">Portal port</label>
<input id="port" name="port" type="number" min="1" max="65535" step="1" value="{port}" required>
<button type="submit">Run checks</button>
</form>
<section aria-labelledby="setup-overview">
<h2 id="setup-overview">Setup overview</h2>
<dl>
<dt>Proposed portal port</dt><dd>{port} · {port_origin}</dd>
<dt>Scope of checks</dt><dd>Offline package bundle and port availability for access from this device only.</dd>
{location_scope}
<dt>Pending before installation</dt><dd>Confirm the installation location, approved package bundle and portal port separately.</dd>
</dl>
<p>{check_state}</p>
</section>{results}
<form method="post">
<button type="submit" name="action" value="stop">Close preview</button>
</form></main></html>"""


class _Handler(BaseHTTPRequestHandler):
    timeout = 3

    def log_message(self, *_):
        # The capability URL and client request never enter a log.
        pass

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler normally includes parts of the client request.
        self._reply(code, "Request rejected. Reopen the preview from the local launcher.",
                    content_type="text/plain")

    def _reply(self, status, body, *, content_type="text/html"):
        payload = body.encode("utf-8")
        self.close_connection = True
        self.send_response_only(status)
        self.send_header("Content-Type", f"{content_type}; charset=utf-8")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Connection", "close")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy", _POLICY)
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(payload)

    def _allowed(self, *, post=False):
        hosts = self.headers.get_all("Host")
        origins = self.headers.get_all("Origin")
        if hosts != [self.server.host] or (
                origins != [self.server.origin] and (post or origins is not None)):
            self.send_error(403)
            return False
        if self.path != self.server.route:
            self.send_error(404)
            return False
        return True

    def do_GET(self):
        if self._allowed():
            self._reply(200, _page(_DEFAULT_PORT, location_selected=self.server.location is not None))

    def do_POST(self):
        if not self._allowed(post=True):
            return
        if self.headers.get_all("Content-Type") != ["application/x-www-form-urlencoded"]:
            self.send_error(415)
            return
        lengths = self.headers.get_all("Content-Length", [])
        if (self.headers.get_all("Transfer-Encoding") or len(lengths) != 1
                or not re.fullmatch(r"[1-9][0-9]?", lengths[0])):
            self.send_error(400)
            return
        length = int(lengths[0])
        body = self.rfile.read(length)
        if body == b"action=stop" and len(body) == length:
            self._reply(200, _STOPPED)
            # shutdown must run outside the single serving thread. The response
            # is written first, then the serving loop exits and closes its socket.
            Thread(target=self.server.shutdown, daemon=True).start()
            return
        field = re.fullmatch(rb"port=([0-9]{1,5})", body) if len(body) == length else None
        if field is None or not 1 <= int(field[1]) <= 65535:
            self._reply(400, _page(_DEFAULT_PORT, (
                "Not checked.", "Not checked. Enter a port from 1 to 65535.",
                "Correct the portal port and run the checks again.",
            ), location="Not checked." if self.server.location is not None else None))
            return
        port = int(field[1])
        _check_location(self.server)
        bound = _verify_bound_packages(self.server)
        packages = (bound if isinstance(bound, _Issue)
                    else _check_packages(self.server.wheelhouse, self.server.manifest, bound=bound))
        binding = _check_port(port)
        location = _check_location(self.server)
        after = _verify_bound_packages(self.server)
        if isinstance(after, _Issue):
            packages = after
        issues = tuple(check for check in (packages, binding, location) if isinstance(check, _Issue))
        next_step = (
            "Resolve the blocked checks and run the preview again." if issues else
            "Review the results and continue with the local installer using the same approved files "
            "and port. The installer checks the files and port again."
        )
        self._reply(200, _page(port, (_summary(packages), _summary(binding), next_step), issues,
                               submitted=True, location=_summary(location) if location is not None else None))


class _PreviewServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, wheelhouse, manifest, *, target_root=None, bound_packages=None):
        self.wheelhouse = wheelhouse.absolute()
        self.manifest = manifest.absolute()
        self.location = None
        self.bound_packages = bound_packages
        if target_root is not None:
            try:
                self.location = BoundLocation(target_root)
            except (InstallationError, OSError, ValueError) as error:
                self.location = _location_problem(error)
            if self.bound_packages is None:
                try:
                    self.bound_packages = BoundPackages(self.wheelhouse, self.manifest)
                except (InstallationError, OSError, RecursionError, ValueError):
                    self.bound_packages = _PACKAGE_INPUT
        self.route = f"/{token_urlsafe(24)}/"
        super().__init__((_LOOPBACK, 0), _Handler)
        self.host = f"{_LOOPBACK}:{self.server_port}"
        self.origin = f"http://{self.host}"

    def server_bind(self):
        # HTTPServer.server_bind would do a hostname lookup.
        network.configure_socket(self.socket)
        TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address

    def handle_error(self, request, client_address):
        print("The preview response could not be completed. Reopen the page and try again.",
              file=sys.stderr)


def _open_browser(url):
    try:
        opened = webbrowser.open(url)
    except (OSError, webbrowser.Error):
        opened = False
    if not opened:
        print("Open the preview URL in a browser on this device.", file=sys.stderr)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--wheelhouse", required=True, type=Path)
    parser.add_argument("--manifest", required=True, type=Path)
    parser.add_argument("--target-root", type=Path, help="Inspect a launcher-selected unused local location.")
    parser.add_argument("--no-browser", action="store_true", help="Print the private preview URL only.")
    options = parser.parse_args(argv)
    try:
        with _PreviewServer(options.wheelhouse, options.manifest, target_root=options.target_root) as server:
            url = server.origin + server.route
            print(url, flush=True)
            if not options.no_browser:
                Thread(target=_open_browser, args=(url,), daemon=True).start()
            server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except OSError:
        print("The local installation preview could not start. Check local networking and retry.",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
