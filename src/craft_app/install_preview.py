"""Preview a local CRAFT installation from approved files."""

import argparse
from html import escape
from http.server import BaseHTTPRequestHandler, HTTPServer
import re
from pathlib import Path
from secrets import token_urlsafe
from socketserver import TCPServer
import sys
from threading import Thread
import webbrowser

from craft_shared import network

from ._installer_packages import InstallationError
from ._installer_preflight import preflight


_LOOPBACK = "127.0.0.1"
_DEFAULT_PORT = 8181
_POLICY = ("default-src 'none'; style-src 'unsafe-inline'; form-action 'self'; "
           "base-uri 'none'; frame-ancestors 'none'")


def _check(wheelhouse, manifest, port):
    try:
        inventory = preflight(wheelhouse, manifest)
    except InstallationError as exc:
        packages = str(exc)
    except Exception:
        packages = ("The package check could not be completed. Check that the approved files "
                    "are readable and this Python includes ensurepip, then try again.")
    else:
        packages = None

    config = {"schema": 1, "services": [{"name": "portal", "bind": _LOOPBACK, "port": port}]}
    try:
        network.preflight(network.validate(config))
    except network.NetworkError as exc:
        binding = str(exc)
    except Exception:
        binding = "The port check could not be completed. Check local networking and try again."
    else:
        binding = None

    package_summary = ("Blocked. " + packages if packages else
                       f"Passed. Release {inventory['release']}, {inventory['wheel_count']} wheels.")
    network_summary = ("Blocked. " + binding if binding else
                       f"Passed. Local port {port} was available at the time of the check.")
    next_step = (
        "Resolve the blocked checks and run the preview again." if packages or binding else
        "Review the results and continue with the local installer using the same approved files "
        "and port. The installer checks the files and port again."
    )
    return package_summary, network_summary, next_step


def _page(port, result=None):
    results = ""
    if result is not None:
        packages, binding, next_step = map(escape, result)
        results = f"""<section aria-labelledby="results">
<h2 id="results">Preview results</h2>
<dl><dt>Offline packages</dt><dd>{packages}</dd>
<dt>Local network</dt><dd>{binding}</dd></dl>
<p>{next_step}</p></section>"""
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
</style>
<main><h1>CRAFT installation preview</h1>
<p>Check the supplied offline packages and a portal port on this device.
The preview creates no installation and does not reserve the portal port.</p>
<form method="post">
<label for="port">Portal port</label>
<input id="port" name="port" type="number" min="1" max="65535" step="1" value="{port}" required>
<button type="submit">Run checks</button>
</form>{results}</main></html>"""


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
            self._reply(200, _page(_DEFAULT_PORT))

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
        field = re.fullmatch(rb"port=([0-9]{1,5})", body) if len(body) == length else None
        if field is None or not 1 <= int(field[1]) <= 65535:
            self._reply(400, _page(_DEFAULT_PORT, (
                "Not checked.", "Not checked. Enter a port from 1 to 65535.",
                "Correct the portal port and run the checks again.",
            )))
            return
        port = int(field[1])
        self._reply(200, _page(port, _check(self.server.wheelhouse, self.server.manifest, port)))


class _PreviewServer(HTTPServer):
    allow_reuse_address = False

    def __init__(self, wheelhouse, manifest):
        self.wheelhouse = wheelhouse.absolute()
        self.manifest = manifest.absolute()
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
    parser.add_argument("--no-browser", action="store_true", help="Print the private preview URL only.")
    options = parser.parse_args(argv)
    try:
        with _PreviewServer(options.wheelhouse, options.manifest) as server:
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
