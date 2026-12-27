"""Verify offline package qualification through the installer CLI."""

from base64 import urlsafe_b64encode
from contextlib import closing, redirect_stderr, redirect_stdout
from hashlib import sha256
from http.client import HTTPConnection
from io import StringIO
import json
import os
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
from threading import Event, Thread
import unittest
from unittest.mock import ANY, patch
from uuid import uuid4
from zipfile import ZipFile

from craft_app import install_preview, installer
from craft_app._installer_packages import InstallationError, provision
from craft_app._installer_preflight import preflight
from craft_shared import network


class WheelFixture(unittest.TestCase):
    def setUp(self):
        area = tempfile.TemporaryDirectory(prefix=f"preflight-{uuid4().hex}-")
        self.addCleanup(area.cleanup)
        self.area = Path(area.name)
        self.wheelhouse = self.area / "wheels"
        self.wheelhouse.mkdir()
        self.manifest = self.area / "synthetic-private-manifest.json"
        self.document = {"schema": 1, "release": "example", "commits": {
            "craft-evidence": "a" * 40, "craft-evidence-shared": "b" * 40,
        }, "wheels": {}}
        self.options = ["preflight", "--wheelhouse", str(self.wheelhouse),
                        "--manifest", str(self.manifest)]

    def wheel(self, distribution, version="1.0", tag="py3-none-any", headers="", name=None,
              *, module=None):
        stem = f"{distribution.replace('-', '_')}-{version}"
        path = self.wheelhouse / f"{stem}-{tag}.whl"
        dist_info = f"{stem}.dist-info"
        files = {
            f"{dist_info}/METADATA": (f"Metadata-Version: 2.1\nName: {name or distribution}\n"
                                      f"Version: {version}\n{headers}\n"),
            f"{dist_info}/WHEEL": f"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: {tag}\n",
            f"{module or distribution.replace('-', '_')}/__init__.py":
                "raise RuntimeError('Package code must never run during preflight')\n",
        }
        records = []
        with ZipFile(path, "w") as archive:
            for filename, content in files.items():
                data = content.encode("ascii")
                digest = urlsafe_b64encode(sha256(data).digest()).decode("ascii").rstrip("=")
                archive.writestr(filename, data)
                records.append(f"{filename},sha256={digest},{len(data)}\n")
            records.append(f"{dist_info}/RECORD,,\n")
            archive.writestr(f"{dist_info}/RECORD", "".join(records))
        self.document["wheels"][path.name] = sha256(path.read_bytes()).hexdigest()
        return path

    def snapshot(self):
        return {path.relative_to(self.area): path.read_bytes() if path.is_file() else None
                for path in self.area.rglob("*")}


class PreflightTests(WheelFixture):
    def invoke(self, error):
        self.manifest.write_text(json.dumps(self.document), encoding="ascii")
        initial = self.snapshot()
        stdout, stderr = StringIO(), StringIO()
        with (patch.object(sys, "argv", ["installer", *self.options]),
              patch.object(installer, "_root") as root,
              patch.object(subprocess, "run") as process,
              patch("socket.socket") as socket,
              redirect_stdout(stdout), redirect_stderr(stderr)):
            self.assertEqual(installer.main(), 1)
        root.assert_not_called()
        process.assert_not_called()
        socket.assert_not_called()
        self.assertEqual(stdout.getvalue(), "")
        self.assertIn(error, json.loads(stderr.getvalue())["error"])
        self.assertNotIn(str(self.area), stderr.getvalue())
        self.assertNotIn("synthetic-private", stderr.getvalue())
        self.assertEqual(self.snapshot(), initial)

    def test_candidate_uses_the_same_approved_inventory(self):
        self.wheel("craft-evidence", headers="Requires-Dist: craft-evidence-shared==1\n")
        self.wheel("craft-evidence-shared")
        self.manifest.write_text(json.dumps(self.document), encoding="ascii")
        checked = preflight(self.wheelhouse, self.manifest)
        slot = self.area / "slot"
        slot.mkdir()
        receipt = provision(slot, self.wheelhouse, self.manifest)
        self.assertEqual(checked["versions"], receipt["versions"])
        self.assertEqual(receipt["manifest"], self.document)
        self.assertEqual(list(slot.iterdir()), [slot / "env"])

    def test_cli_with_approved_wheels_and_marker(self):
        self.wheel("craft-evidence", headers=(
            "Requires-Python: >=3.10\nRequires-Dist: craft-evidence-shared[task]==1.0\n"
            "Requires-Dist: ignored-wheel; sys_platform == 'other-platform'\n"))
        self.wheel("craft-evidence-shared", headers=(
            "Provides-Extra: task\nRequires-Dist: helper==2; extra == 'task'\n"))
        self.wheel("helper", version="2")
        self.manifest.write_text(json.dumps(self.document), encoding="ascii")
        env = dict(os.environ, PYTHONPATH=str(Path(__file__).resolve().parents[1] / "src"))
        initial = self.snapshot()
        result = subprocess.run([sys.executable, "-B", "-S", "-m", "craft_app.installer",
                                 *self.options], env=env, cwd=self.area, timeout=30,
                                capture_output=True, check=True)
        self.assertEqual(result.stderr, b"")
        self.assertEqual(json.loads(result.stdout), {
            "preflight": True, "release": "example", "wheel_count": 3,
            "versions": {"craft-evidence": "1.0", "craft-evidence-shared": "1.0"},
        })
        self.assertEqual(self.snapshot(), initial)

    def test_missing_and_modified_wheel(self):
        path = self.wheel("craft-evidence")
        data = path.read_bytes()
        path.unlink()
        self.invoke("absent")
        path.write_bytes(data + b"different")
        self.invoke("checksum mismatch")

    def test_missing_shared_and_extra_application_wheel(self):
        self.wheel("craft-evidence")
        self.invoke("approved commits must match")
        self.wheel("craft-evidence-shared")
        self.wheel("craft-knowledge")
        self.invoke("approved commits must match")

    def test_archive_requires_matching_commit_wheel_and_package(self):
        self.wheel("craft-evidence")
        self.wheel("craft-evidence-shared")
        self.document["commits"]["craft-archive"] = "c" * 40
        self.invoke("approved commits must match")
        wrong_name = self.wheel("craft-archive", version="0.1.0.dev2", name="other")
        self.invoke("metadata disagree")
        del self.document["wheels"][wrong_name.name]
        old = self.wheel("craft-archive", version="0.1.0.dev1")
        self.invoke("supported Archive wheel version is 0.1.0.dev2")
        del self.document["wheels"][old.name]
        self.wheel("craft-archive", version="0.1.0.dev2", module="other")
        self.invoke("must provide the craft_archive package")
        path = self.wheel("craft-archive", version="0.1.0.dev2")
        data = path.read_bytes()
        path.unlink()
        self.invoke("absent")
        path.write_bytes(data + b"different")
        self.invoke("checksum mismatch")
        path.write_bytes(data)
        del self.document["commits"]["craft-archive"]
        self.invoke("approved commits must match")

    def test_archive_preflight_without_knowledge(self):
        self.wheel("craft-evidence")
        self.wheel("craft-evidence-shared")
        self.wheel("craft-archive", version="0.1.0.dev2")
        self.document["commits"]["craft-archive"] = "c" * 40
        self.manifest.write_text(json.dumps(self.document), encoding="ascii")
        self.assertEqual(preflight(self.wheelhouse, self.manifest)["versions"], {
            "craft-evidence": "1.0", "craft-evidence-shared": "1.0", "craft-archive": "0.1.0.dev2",
        })

    def test_invalid_archive_and_disagreeing_identity(self):
        path = self.wheel("craft-evidence", name="other")
        self.invoke("metadata disagree")
        path.write_bytes(b"synthetic")
        self.document["wheels"][path.name] = sha256(path.read_bytes()).hexdigest()
        self.invoke("Invalid wheel archive")

    def test_incompatible_platform_or_python(self):
        path = self.wheel("craft-evidence", tag="py3-none-synthetic_platform")
        self.invoke("incompatible with this Python platform")
        del self.document["wheels"][path.name]
        self.wheel("craft-evidence", headers="Requires-Python: >=99\n")
        self.invoke("different Python version")

    def test_duplicate_distribution(self):
        self.wheel("craft-evidence")
        self.wheel("craft-evidence", version="2")
        self.invoke("exactly one wheel")

    def test_missing_and_conflicting_dependencies_and_extras(self):
        self.wheel("craft-evidence", headers="Requires-Dist: craft-evidence-shared[task]==1\n")
        self.wheel("craft-evidence-shared")
        self.invoke("unavailable extra")
        self.wheel("craft-evidence-shared", headers=(
            "Provides-Extra: task\nRequires-Dist: helper>=2; extra == 'task'\n"))
        self.invoke("dependency wheel is missing")
        self.wheel("helper")
        self.invoke("different wheel version")

    def test_reject_active_direct_url_without_showing_it(self):
        self.wheel("craft-evidence", headers=(
            "Requires-Dist: craft-evidence-shared @ https://example.invalid/synthetic-private.whl\n"))
        self.wheel("craft-evidence-shared")
        self.invoke("direct URL dependencies")


class _PreviewFixture(WheelFixture):
    def setUp(self):
        super().setUp()
        self.payload = self.wheel("craft-evidence", headers="Requires-Dist: craft-evidence-shared\n")
        self.wheel("craft-evidence-shared")
        self.manifest.write_text(json.dumps(self.document), encoding="ascii")

    def start_preview(self, target_root=None):
        with patch.object(socket, "getfqdn", side_effect=AssertionError):
            self.server = install_preview._PreviewServer(self.wheelhouse, self.manifest,
                                                         target_root=target_root)
        self.addCleanup(self.server.server_close)
        def serve():
            with self.server:
                self.server.serve_forever(poll_interval=.01)

        self.worker = Thread(target=serve)
        self.worker.start()
        self.addCleanup(self.worker.join, 3)
        self.addCleanup(self.server.shutdown)

    def request(self, method="GET", body=None, headers=None, route=None):
        connection = HTTPConnection(*self.server.server_address, timeout=5)
        try:
            connection.request(method, route or self.server.route, body, headers or {})
            reply = connection.getresponse()
            return reply.status, dict(reply.getheaders()), reply.read().decode("utf-8")
        finally:
            connection.close()

    def submit(self, body, **headers):
        fields = {"Origin": self.server.origin, "Content-Type": "application/x-www-form-urlencoded"}
        return self.request("POST", body, fields | headers)


class PreviewTests(_PreviewFixture):
    def setUp(self):
        super().setUp()
        self.start_preview()

    def test_preview_reads_only_approved_files_and_can_recheck_port(self):
        baseline = self.snapshot()
        status, headers, page = self.request()
        self.assertEqual(status, 200)
        self.assertEqual(headers["Cache-Control"], "no-store")
        self.assertIn("frame-ancestors 'none'", headers["Content-Security-Policy"])
        self.assertIn('value="8181"', page)
        self.assertNotIn("Preview results", page)
        self.assertIn("<h2 id=\"setup-overview\">Setup overview</h2>", page)
        self.assertIn("8181 · Suggested by this preview", page)
        self.assertIn("Run checks to test this port.", page)
        self.assertIn("Offline package bundle and port availability for access from this device only.", page)
        self.assertIn("Confirm the installation location, approved package bundle and portal port separately.", page)
        self.assertNotIn("<dt>Installation location</dt>", page)

        with socket.socket() as occupied:
            network.configure_socket(occupied)
            occupied.bind((install_preview._LOOPBACK, 0))
            occupied.listen(1)
            port = occupied.getsockname()[1]
            body = f"port={port}"
            status, _, page = self.submit(body)
            self.assertEqual(status, 200)
            self.assertIn("Release example, 2 wheels", page)
            self.assertIn("Blocked.", page)
            self.assertRegex(page, r"Reference [0-9a-f]{32}</p>")
            self.assertIn("Local network preflight", page)
            self.assertIn("run the preview again", page)
            self.assertIn(f'value="{port}"', page)
            self.assertIn(f"{port} · Port submitted for this check", page)
            self.assertIn("The results below apply to this port.", page)
        for _ in range(2):
            status, _, page = self.submit(body)
            self.assertEqual(status, 200)
            self.assertIn(f"Local port {port} was available", page)
            self.assertIn(f"{port} · Port submitted for this check", page)
            self.assertIn("installer checks the files and port again", page)
            self.assertNotIn(str(self.area), page)
            self.assertNotIn("Local diagnosis", page)
            self.assertNotIn("<dt>Installation location</dt>", page)
        self.assertEqual(self.snapshot(), baseline)

    def test_setup_overview_does_not_label_invalid_input_as_checked(self):
        baseline = self.snapshot()
        with (patch.object(install_preview, "preflight") as packages,
              patch.object(network, "preflight") as binding):
            status, _, page = self.submit("port=65536")
        self.assertEqual(status, 400)
        self.assertIn("8181 · Suggested by this preview", page)
        self.assertIn("Run checks to test this port.", page)
        self.assertNotIn("Port submitted for this check", page)
        self.assertNotIn("The results below apply to this port.", page)
        packages.assert_not_called()
        binding.assert_not_called()
        self.assertEqual(self.snapshot(), baseline)

    def test_modified_wheel_and_unknown_failure_have_safe_output(self):
        self.payload.write_bytes(b"synthetic change")
        baseline = self.snapshot()
        _, _, page = self.submit(f"port={self.server.server_port}")
        self.assertIn("Wheel checksum mismatch", page)
        self.assertIn("A wheel did not match its approved SHA-256 digest.", page)
        self.assertNotIn(str(self.area), page)
        with patch.object(install_preview, "preflight", side_effect=RuntimeError("private marker")):
            _, _, page = self.submit(f"port={self.server.server_port}")
        self.assertIn("package check could not be completed", page)
        self.assertNotIn("private marker", page)
        self.assertEqual(self.snapshot(), baseline)

    def test_partial_preview_survives_unknown_network_error_and_diagnosis_failure(self):
        baseline = self.snapshot()
        body = f"port={self.server.server_port}"
        with patch.object(network, "preflight", side_effect=RuntimeError("private marker")):
            status, _, page = self.submit(body)
            self.assertEqual(status, 200)
            self.assertIn("Passed. Release example, 2 wheels.", page)
            message = "Blocked. The port check could not be completed. Cause undetermined."
            self.assertEqual(page.count(message), 2)
            reference = re.search(r"Reference ([0-9a-f]{32})</p>", page)[1]
            self.assertNotIn("private marker", page)
            self.assertNotIn(self.server.route, page)
            self.assertEqual(self.request(route=f"/{reference}/")[0], 404)
            status, _, denied = self.request(headers={"Origin": "http://other.invalid"})
            self.assertEqual(status, 403)
            self.assertNotIn(reference, denied)

            with patch.object(install_preview, "token_hex", side_effect=RuntimeError("sink marker")):
                status, _, without = self.submit(body)
            self.assertEqual(status, 200)
            self.assertEqual(re.sub(r"<details>.*?</details>", "", page), without)
        self.assertEqual(self.snapshot(), baseline)

    def test_two_failed_checks_share_a_fresh_safe_reference(self):
        body = f"port={self.server.server_port}"
        with (patch.object(install_preview, "preflight", side_effect=InstallationError(
                    str(self.manifest))),
              patch.object(network, "preflight", side_effect=network.NetworkError(self.server.route))):
            _, _, first = self.submit(body)
            _, _, second = self.submit(body)
        pattern = r"Reference ([0-9a-f]{32})</p>"
        self.assertEqual(len(re.findall(pattern, first)), 1)
        self.assertEqual(len(re.findall(pattern, second)), 1)
        self.assertNotEqual(re.search(pattern, first)[1], re.search(pattern, second)[1])
        self.assertIn("Offline package verifier", first)
        self.assertIn("Local network preflight", first)
        self.assertNotIn(str(self.manifest), first)
        self.assertNotIn(self.server.route, first)

    def test_request_gate_precedes_package_and_port_checks(self):
        body = f"port={self.server.server_port}"
        origin = {"Origin": self.server.origin}
        with (patch.object(install_preview, "preflight") as packages,
              patch.object(network, "preflight") as binding):
            self.assertEqual(self.request(headers={"Host": "other.invalid"})[0], 403)
            self.assertEqual(self.request(headers={"Origin": "http://other.invalid"})[0], 403)
            self.assertEqual(self.request(route="/")[0], 404)
            # These decisions happen before the server reads a body.
            self.assertEqual(self.request("POST", b"")[0], 403)
            self.assertEqual(self.submit(b"", Origin="null")[0], 403)
            self.assertEqual(self.submit(b"", Host="other.invalid")[0], 403)
            self.assertEqual(self.request("POST", b"", origin)[0], 415)
            self.assertEqual(self.submit("port=65536")[0], 400)
            self.assertEqual(self.submit(body + "&manifest=other")[0], 400)
            packages.assert_not_called()
            binding.assert_not_called()
        self.assert_preview_stops()

    def test_stop_requires_a_bound_post_and_releases_the_preview_port(self):
        baseline = self.snapshot()
        body = "action=stop"
        origin = {"Origin": self.server.origin, "Content-Type": "application/x-www-form-urlencoded"}
        self.assertEqual(self.request(route=self.server.route + "?" + body)[0], 404)
        self.assertEqual(self.request("POST", b"", origin, route="/")[0], 404)
        self.assertEqual(self.request("POST", b"")[0], 403)
        self.assertEqual(self.submit(b"", Host="other.invalid")[0], 403)
        self.assertEqual(self.submit(b"", Origin="http://other.invalid")[0], 403)
        self.assertEqual(self.submit(body + "&port=8181")[0], 400)
        self.assert_preview_stops()
        self.assertEqual(self.snapshot(), baseline)

    def test_late_body_on_rejected_route_cannot_stop_preview(self):
        baseline = self.snapshot()
        body = b"action=stop"
        request_closed = Event()
        shutdown_request = self.server.shutdown_request

        def observe_close(request):
            shutdown_request(request)
            request_closed.set()

        with (patch.object(self.server, "shutdown_request", side_effect=observe_close),
              closing(HTTPConnection(*self.server.server_address, timeout=5)) as connection):
            connection.putrequest("POST", "/")
            connection.putheader("Origin", self.server.origin)
            connection.putheader("Content-Type", "application/x-www-form-urlencoded")
            connection.putheader("Content-Length", str(len(body)))
            connection.endheaders()
            self.assertTrue(request_closed.wait(5))
            # Winsock can abort this connection when the body follows the close.
            try:
                connection.send(body)
                reply = connection.getresponse()
                page = reply.read()
            except ConnectionAbortedError as error:
                if os.name != "nt" or error.winerror != 10053:
                    raise
            else:
                self.assertEqual(reply.status, 404)
                self.assertEqual(page, b"Request rejected. Reopen the preview from the local launcher.")
        self.assert_preview_stops()
        self.assertEqual(self.snapshot(), baseline)

    def assert_preview_stops(self):
        status, _, page = self.request()
        self.assertEqual(status, 200)
        self.assertIn("Close preview", page)
        with (patch.object(install_preview, "preflight") as packages,
              patch.object(network, "preflight") as binding):
            status, headers, page = self.submit("action=stop")
            self.assertEqual(status, 200)
            self.assertEqual(int(headers["Content-Length"]), len(page.encode("utf-8")))
            self.assertIn("<h1>Preview closed</h1>", page)
            self.assertNotIn(self.server.route, page)
            packages.assert_not_called()
            binding.assert_not_called()

        self.worker.join(3)
        self.assertFalse(self.worker.is_alive())
        with socket.socket() as replacement:
            network.configure_socket(replacement)
            replacement.bind(self.server.server_address)
            replacement.listen(1)

    def test_launch_opens_browser_by_default_and_supports_test_mode(self):
        for flags, launches in (([], 1), (["--no-browser"], 0)):
            output = StringIO()
            opened = Event()
            with (patch.object(install_preview._PreviewServer, "serve_forever",
                               side_effect=lambda: self.assertTrue(opened.wait(3)) if launches else None),
                  patch.object(install_preview.webbrowser, "open", side_effect=lambda url: opened.set() or True)
                  as browser,
                  redirect_stdout(output)):
                self.assertEqual(install_preview.main([*self.options[1:], *flags]), 0)
            url = output.getvalue().strip()
            self.assertRegex(url, r"^http://127\.0\.0\.1:[0-9]+/[\w-]{32}/$")
            self.assertEqual(browser.call_count, launches)
            if launches:
                browser.assert_called_once_with(url)


class PreviewLocationTests(_PreviewFixture):
    def setUp(self):
        super().setUp()
        self.parent = self.area / "private-parent-marker"
        self.parent.mkdir(mode=0o700)
        self.target = self.parent / "private-target-marker"
        with socket.socket() as available:
            network.configure_socket(available)
            available.bind(("127.0.0.1", 0))
            self.port = available.getsockname()[1]
        self.body = f"port={self.port}"

    def check(self):
        status, _, page = self.submit(self.body)
        self.assertEqual(status, 200)
        self.assertNotIn(str(self.area), page)
        self.assertNotIn(self.parent.name, page)
        self.assertNotIn(self.target.name, page)
        return page

    def test_selected_location_full_check_and_orderly_close(self):
        self.start_preview(self.target)
        baseline = self.snapshot()
        _, _, page = self.request()
        self.assertIn("Selected by the local launcher", page)
        self.assertNotIn("The target was unused", page)
        page = self.check()
        self.assertIn("Passed. Release example, 2 wheels.", page)
        self.assertIn("was available at the time of the check", page)
        self.assertIn("Checked. The target was unused", page)
        if os.name == "nt":
            self.assertIn("Verify Windows folder permissions before installation.", page)
            self.assertNotIn("excludes group and other access", page)
        else:
            self.assertIn("excludes group and other access", page)
        with patch.object(install_preview.BoundLocation, "verify") as verify:
            status, _, page = self.submit(self.body + "&target=synthetic-browser-path")
            self.assertEqual(status, 400)
            self.assertNotIn("synthetic-browser-path", page)
            self.assertIn("<dt>Installation location</dt><dd>Not checked.", page)
            status, headers, page = self.submit("action=stop")
            self.assertEqual(status, 200)
            self.assertEqual(int(headers["Content-Length"]), len(page.encode("utf-8")))
            self.assertIn("<h1>Preview closed</h1>", page)
            verify.assert_not_called()
        self.worker.join(3)
        self.assertFalse(self.worker.is_alive())
        with socket.socket() as replacement:
            network.configure_socket(replacement)
            replacement.bind(self.server.server_address)
            replacement.listen(1)
        self.assertEqual(self.snapshot(), baseline)

    def test_existing_target_blocks_and_preserves_contents(self):
        self.target.mkdir()
        (self.target / "staging.json").write_text("synthetic retained record", encoding="ascii")
        baseline = self.snapshot()
        self.start_preview(self.target)
        page = self.check()
        self.assertIn("Passed. Release example, 2 wheels.", page)
        self.assertIn("Blocked. Choose an unused local location and reopen the preview.", page)
        self.assertNotIn("synthetic retained record", page)
        self.assertEqual(self.snapshot(), baseline)

    def test_parent_replacement_invalidates_previous_location(self):
        self.start_preview(self.target)
        self.assertIn("Checked. The target was unused", self.check())
        original = self.parent.with_name("old-synthetic-parent")
        self.parent.rename(original)
        self.parent.mkdir(mode=0o700)
        baseline = self.snapshot()
        page = self.check()
        self.assertIn("The selected parent directory changed.", page)
        self.assertNotIn("Checked. The target was unused", page)
        self.assertEqual(self.snapshot(), baseline)

    def test_target_appearing_during_checks_blocks_location(self):
        self.start_preview(self.target)
        check_port = install_preview._check_port

        def finish_port_check(port):
            self.target.mkdir()
            return check_port(port)

        with patch.object(install_preview, "_check_port", side_effect=finish_port_check):
            page = self.check()
        self.assertIn("Blocked. Choose an unused local location and reopen the preview.", page)
        self.assertNotIn("Checked. The target was unused", page)
        self.assertEqual(list(self.target.iterdir()), [])

    def test_launcher_manifest_change_invalidates_previous_package_result(self):
        self.start_preview(self.target)
        self.assertIn("Passed. Release example, 2 wheels.", self.check())
        self.manifest.write_bytes(self.manifest.read_bytes() + b"\n")
        baseline = self.snapshot()
        page = self.check()
        self.assertIn("The approved inputs no longer match the launcher selection.", page)
        self.assertNotIn("Passed. Release example, 2 wheels.", page)
        self.assertEqual(self.snapshot(), baseline)

    def test_manifest_parser_recursion_blocks_packages_without_preventing_preview_start(self):
        source = '{"synthetic":"private-synthetic-manifest-marker"}'
        self.manifest.write_bytes(source.encode("ascii"))
        baseline = self.snapshot()
        with patch("craft_app._installer_packages.json.loads",
                   side_effect=RecursionError("private-synthetic-parser-marker")) as parse:
            self.start_preview(self.target)
        parse.assert_called_once_with(source, object_pairs_hook=ANY)
        self.assertEqual(self.request()[0], 200)

        page = self.check()
        self.assertIn("Blocked. Check that the approved manifest and wheels are present and readable", page)
        self.assertIn("Checked. The target was unused", page)
        self.assertNotIn("private-synthetic-manifest-marker", page)
        self.assertNotIn("private-synthetic-parser-marker", page)
        self.assertNotIn("RecursionError", page)
        self.assertEqual(self.snapshot(), baseline)

    def test_deep_location_is_rejected(self):
        target = self.parent.joinpath(*(["unused"] * 33))
        baseline = self.snapshot()
        self.start_preview(target)
        self.assertIn("Choose a short, absolute path on local storage.", self.check())
        self.assertEqual(self.snapshot(), baseline)

    def test_cli_passes_target_only_from_launcher(self):
        output = StringIO()
        with (patch.object(install_preview._PreviewServer, "serve_forever"),
              patch.object(install_preview, "BoundLocation", wraps=install_preview.BoundLocation) as inspect,
              redirect_stdout(output)):
            self.assertEqual(install_preview.main([*self.options[1:], "--no-browser",
                                                   "--target-root", str(self.target)]), 0)
        inspect.assert_called_once_with(self.target)
        self.assertRegex(output.getvalue().strip(), r"^http://127\.0\.0\.1:[0-9]+/[\w-]{32}/$")
        self.assertFalse(self.target.exists())
