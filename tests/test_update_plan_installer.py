from base64 import urlsafe_b64encode
from contextlib import contextmanager
from hashlib import sha256
import json
from pathlib import Path
import socket
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

from craft_app import installer
from craft_app.update_plan import PlanError, Release, Requirement, UpdateCoordinator, VersionRules, build_plan
from craft_app.update_plan_installer import StoppedProbeBackend
from craft_app.update_plan_packages import WheelBundle, select_bundle


_NETWORK = """
def validate(config):
    if (config['schema'] != 1 or len(config['services']) != 1
            or config['services'][0]['bind'] != '127.0.0.1'):
        raise NetworkError('Only the synthetic loopback fixture is supported')
    return config

class NetworkError(Exception):
    pass

def preflight(config):
    validate(config)
"""

_WORKER = """
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import sys
import threading

class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        if self.path != '/health':
            self.send_error(404)
            return
        self.send_response(200)
        self.end_headers()
        self.wfile.write(b'{"ready": true}')

def main():
    if ('--probe' in sys.argv) == LIVE or '--supervised' not in sys.argv:
        return 2
    configuration = Path(sys.argv[sys.argv.index('--config') + 1])
    service, = json.loads(configuration.read_text(encoding="ascii"))['services']
    if service['bind'] != '127.0.0.1':
        return 2
    with HTTPServer((service['bind'], service['port']), Handler) as server:
        if FAIL:
            with (configuration.parent.parent / 'broken-started.json').open('x') as proof:
                json.dump(server.server_address[1], proof)
            return 17
        def wait_for_close():
            sys.stdin.buffer.read()
            server.shutdown()
        threading.Thread(target=wait_for_close, daemon=True).start()
        print('{"ready": true}', flush=True)
        server.serve_forever(poll_interval=0.05)

if __name__ == '__main__':
    sys.exit(main())
"""


def make_wheel(directory, project, version, modules, dependencies=""):
    stem = f"{project.replace('-', '_')}-{version}"
    path = directory / f"{stem}-py3-none-any.whl"
    info = f"{stem}.dist-info"
    files = dict(modules)
    files[f"{info}/METADATA"] = (f"Metadata-Version: 2.1\nName: {project}\nVersion: {version}\n"
                                 f"{dependencies}\n")
    files[f"{info}/WHEEL"] = "Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    with ZipFile(path, "x") as archive:
        records = []
        for name, value in files.items():
            data = value.encode("ascii")
            digest = urlsafe_b64encode(sha256(data).digest()).decode("ascii").rstrip("=")
            archive.writestr(name, data)
            records.append(f"{name},sha256={digest},{len(data)}\n")
        archive.writestr(f"{info}/RECORD", "".join(records) + f"{info}/RECORD,,\n")
    return path


def make_bundle(directory, version, *, fail=False, live=False, maintenance=False):
    directory.mkdir()
    shared = make_wheel(directory, "craft-evidence-shared", version, {
        "craft_shared/__init__.py": "", "craft_shared/network.py": _NETWORK,
    })
    readiness = 'MAINTENANCE_READINESS = "sealed-sql-v1"\n' if maintenance else ""
    app = make_wheel(directory, "craft-evidence", version, {
        "craft_app/__init__.py": "", "craft_app/__main__.py": readiness + f"FAIL = {fail!r}\nLIVE = {live!r}\n" + _WORKER,
    }, f"Requires-Dist: craft-evidence-shared == {version}\n")
    wheels = {wheel.name: sha256(wheel.read_bytes()).hexdigest() for wheel in (shared, app)}
    document = {"schema": 1, "release": f"synthetic-{version}",
                "commits": {"craft-evidence": wheels[app.name][:40],
                            "craft-evidence-shared": wheels[shared.name][:40]}, "wheels": wheels}
    manifest = directory / "manifest.json"
    manifest.write_text(json.dumps(document), encoding="ascii")
    return WheelBundle(directory, manifest, installer._digest(document))


class BundleRepository:
    def __init__(self, bundle):
        self.bundle = bundle
        self.cached = None
        self.requests = []
        self.blocked = False

    def allows_artifact(self, artifact):
        return not self.blocked and artifact == self.bundle.artifact

    def local(self, artifact):
        return self.cached

    def permits(self, artifact, source):
        return source == "approved-source"

    def fetch(self, artifact, source):
        self.requests.append((artifact, source))
        return self.bundle


class InstallerPlanTests(unittest.TestCase):
    def setUp(self):
        self.area_handle = tempfile.TemporaryDirectory(prefix=f"up-{uuid4().hex[:8]}-")
        self.addCleanup(self.cleanup_area)
        self.area = Path(self.area_handle.name).resolve()

    def cleanup_area(self):
        self.area_handle.cleanup()
        self.assertFalse(self.area.exists())

    def install(self, name, bundle, reservation, *, probe=True):
        endpoint = reservation.getsockname()
        reservation.close()
        root = self.area / name
        config = self.area / (name + ".json")
        config.write_text(json.dumps({"schema": 1, "services": [
            {"name": "portal", "bind": endpoint[0], "port": endpoint[1]}
        ]}), encoding="ascii")
        installer.execute(SimpleNamespace(action="install", root=root,
                                          wheelhouse=bundle.wheelhouse, manifest=bundle.manifest,
                                          config=config, probe=probe, confirm_proxy=False))
        return root, endpoint

    def test_real_installer_returns_all_probe_bundles_after_late_startup_failure(self):
        earlier = make_bundle(self.area / "A", "1.0")
        next_bundle = make_bundle(self.area / "B", "2.0")
        broken = make_bundle(self.area / "C", "2.0", fail=True)
        maintenance = self.area / "plan"
        maintenance.mkdir(mode=0o700)
        with socket.socket() as first, socket.socket() as second:
            first.bind(("127.0.0.1", 0))
            second.bind(("127.0.0.1", 0))
            first_root, first_endpoint = self.install("first", earlier, first)
            second_root, second_endpoint = self.install("second", earlier, second)
        old = {name: Release("1.0", earlier.artifact, sequence=1) for name in ("first", "second")}
        packages = {"first": (Release("2.0", next_bundle.artifact, sequence=2),),
                    "second": (Release("2.0", broken.artifact, (Requirement("first", ("2.0",)),),
                                       sequence=2),)}
        plan = build_plan(old, packages, {"second": "2.0"}, {})

        def authorize(fingerprint, approval):
            if fingerprint != approval:
                raise PlanError("Probe plan approval mismatch.")

        def allow_artifact(instance, artifact):
            allowed = {earlier.artifact, next_bundle.artifact if instance == "first" else broken.artifact}
            if artifact not in allowed:
                raise PlanError("Probe package is outside the approved inventory.")

        roots = {"first": first_root, "second": second_root}
        bundles = {bundle.artifact: bundle for bundle in (earlier, next_bundle, broken)}
        with StoppedProbeBackend(roots, bundles, authorize=authorize, allow_artifact=allow_artifact,
                                 rules=lambda _: VersionRules(), authorize_rules=authorize) as backend:
            initial = {name: backend.observe(name) for name in roots}
            result = UpdateCoordinator(maintenance, backend).execute(plan, plan.fingerprint)
            self.assertEqual((result.update, result.rollback), ("failed", "restored"))
            self.assertEqual(installer.read(self.area / "broken-started.json"), second_endpoint[1])
            # The first installer committed its update and then a separate
            # generation returning to A. The failing installer committed neither.
            self.assertEqual(installer._state(first_root)["generation"], 3)
            self.assertEqual(installer._state(second_root)["generation"], 1)
            for name in roots:
                self.assertEqual(backend.observe(name).release, earlier.artifact)
                self.assertEqual(backend.observe(name).confirmed_state, initial[name].confirmed_state)
                self.assertFalse((roots[name] / "staging.json").exists())
                self.assertFalse((roots[name] / "worker.json").exists())
                self.assertFalse(installer._running(roots[name]))
            lock = installer._lock
            removal_journal = first_root / installer.JOURNAL

            @contextmanager
            def interrupted_removal(path, **options):
                with lock(path, **options):
                    if path == first_root / "control.lock":
                        installer._write(removal_journal, {"synthetic": True})
                    yield

            # The journal appears between the first root check and acquisition
            # of the same control lock used by a normal installer command.
            with patch.object(installer, "_lock", interrupted_removal):
                with self.assertRaisesRegex(PlanError, "Confirmed removal"):
                    backend.quiesce(plan)
            self.assertEqual(installer.read(removal_journal), {"synthetic": True})
            self.assertEqual(installer._state(first_root)["generation"], 3)
        for address in (first_endpoint, second_endpoint):
            with socket.socket() as client:
                self.assertNotEqual(client.connect_ex(address), 0)

    def test_verify_selected_source_and_keep_offline_check_read_only(self):
        bundle = make_bundle(self.area / "A", "1.0")
        source = BundleRepository(bundle)
        with self.assertRaisesRegex(PlanError, "unavailable offline"):
            select_bundle(source, bundle.artifact)
        with self.assertRaisesRegex(PlanError, "restricted"):
            select_bundle(source, bundle.artifact, download_from="other-source")
        self.assertEqual(source.requests, [])
        self.assertEqual(select_bundle(source, bundle.artifact,
                                       download_from="approved-source"), bundle)
        source.cached = bundle
        self.assertEqual(select_bundle(source, bundle.artifact), bundle)
        self.assertEqual(source.requests, [(bundle.artifact, "approved-source")])
        source.blocked = True
        with self.assertRaisesRegex(PlanError, "package is restricted"):
            select_bundle(source, bundle.artifact)
        source.blocked = False
        self.assertFalse(any(self.area.rglob("env")))
        target = next(bundle.wheelhouse.glob("*.whl")).resolve()
        target.write_bytes(b"synthetic replacement")
        with self.assertRaises(installer.InstallationError):
            select_bundle(source, bundle.artifact, download_from="approved-source")
        self.assertEqual(len(source.requests), 1)
