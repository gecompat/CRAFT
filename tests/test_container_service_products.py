"""Opt-in qualification against approved, already local vendor images."""

from base64 import b64decode, urlsafe_b64encode
from contextlib import contextmanager, nullcontext, redirect_stdout
from hashlib import sha256
from http.client import HTTPResponse
from io import BytesIO, StringIO
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
import unittest
from zipfile import ZipFile

from craft_app import container_service as cli
from craft_app import installer


RUN = os.environ.get("CRAFT_TEST_SERVICE_RUN")
ENGINE = os.environ.get("CRAFT_TEST_SERVICE_ENGINE")
QDRANT = os.environ.get("CRAFT_TEST_SERVICE_QDRANT")
OLLAMA = os.environ.get("CRAFT_TEST_SERVICE_OLLAMA")
QDRANT_VERSION = os.environ.get("CRAFT_TEST_SERVICE_QDRANT_VERSION")
TMP = os.environ.get("CRAFT_TEST_SERVICE_TMP")
WHEELHOUSE = os.environ.get("CRAFT_TEST_SERVICE_WHEELHOUSE")
MANIFEST = os.environ.get("CRAFT_TEST_SERVICE_MANIFEST")
SRC = Path(__file__).resolve().parents[1] / "src"

HTTP_PROBE = r"""
set -e
body=$3
LC_ALL=C
exec 3<>/dev/tcp/127.0.0.1/6333
printf '%s %s HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' \
    "$1" "$2" "${#body}" "$body" >&3
base64 -w0 <&3
"""

PROBE_WORKER = """
import http.server
import json
import sys
import threading

with open(sys.argv[sys.argv.index("--config") + 1], encoding="utf-8") as stream:
    endpoint = json.load(stream)["services"][0]

class Probe(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = b'{"ready":true}' if self.path == "/health" else b'{}'
        self.send_response(200 if self.path == "/health" else 404)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass

with http.server.HTTPServer((endpoint["bind"], endpoint["port"]), Probe) as server:
    thread = threading.Thread(target=server.serve_forever)
    thread.start()
    try:
        print('{"ready":true}', flush=True)
        sys.stdin.buffer.read()
    finally:
        server.shutdown()
        thread.join()
"""

PROBE_NETWORK = """
import socket

class NetworkError(Exception):
    pass

def validate(config):
    service, = config["services"]
    if service["name"] != "portal" or service["bind"] != "127.0.0.1":
        raise NetworkError("Use the disposable loopback probe.")
    return config

def preflight(config):
    service, = validate(config)["services"]
    with socket.socket() as listener:
        listener.bind((service["bind"], service["port"]))
"""


def _wheel(directory, name, files):
    stem = f"{name.replace('-', '_')}-1.0"
    metadata = f"{stem}.dist-info"
    entries = dict(files)
    entries[f"{metadata}/METADATA"] = f"Metadata-Version: 2.1\nName: {name}\nVersion: 1.0\n\n".encode()
    entries[f"{metadata}/WHEEL"] = b"Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n"
    path = directory / f"{stem}-py3-none-any.whl"
    with ZipFile(path, "w") as archive:
        records = []
        for filename, data in entries.items():
            archive.writestr(filename, data)
            digest = urlsafe_b64encode(sha256(data).digest()).decode().rstrip("=")
            records.append(f"{filename},sha256={digest},{len(data)}\n")
        records.append(f"{metadata}/RECORD,,\n")
        archive.writestr(f"{metadata}/RECORD", "".join(records))
    return path


def _native_inputs(parent):
    """Package actual deinstaller modules with a standard-library probe worker."""
    wheelhouse = parent / "wheels"
    wheelhouse.mkdir()
    files = {f"craft_app/{name}.py": (SRC / "craft_app" / f"{name}.py").read_bytes()
             for name in ("__init__", "installer", "_installer_packages", "_installer_runtime",
                          "_installer_uninstall", "container_service")}
    # Keep module import inert when the installed validator checks dependencies.
    files["craft_app/__main__.py"] = ('if __name__ == "__main__":\n' +
                                      "".join("    " + line + "\n" for line in PROBE_WORKER.splitlines())).encode()
    app = _wheel(wheelhouse, "craft-evidence", files)
    shared = _wheel(wheelhouse, "craft-evidence-shared", {
        "craft_shared/__init__.py": b"", "craft_shared/network.py": PROBE_NETWORK.encode(),
    })
    manifest = parent / "manifest.json"
    manifest.write_text(json.dumps({
        "schema": 1, "release": "synthetic-uninstall-fixture",
        "commits": {"craft-evidence": "a" * 40, "craft-evidence-shared": "b" * 40},
        "wheels": {wheel.name: sha256(wheel.read_bytes()).hexdigest() for wheel in (app, shared)},
    }))
    config, port = _native_plan(parent)
    return str(wheelhouse), str(manifest), config, port


def _native_plan(parent):
    with socket.socket() as candidate:
        candidate.bind(("127.0.0.1", 0))
        port = candidate.getsockname()[1]
    config = parent / "plan.json"
    config.write_text(json.dumps({"schema": 1, "services": [
        {"name": "portal", "bind": "127.0.0.1", "port": port}]}))
    return str(config), port


class _Wire:
    def __init__(self, content):
        self.content = content

    def makefile(self, *_):
        return BytesIO(self.content)


def _snapshot(engine):
    commands = {
        "containers": ("ps", "-aq", "--no-trunc"),
        "volumes": ("volume", "ls", "-q"),
        "images": ("image", "ls", "--no-trunc", "--format", "{{.ID}}"),
        "networks": ("network", "ls", "--no-trunc", "--format", "{{.ID}}"),
    }
    return {name: set(engine.call(*args).splitlines()) for name, args in commands.items()}


@unittest.skipUnless(RUN and ENGINE, "Supply the run ID and local container engine for product qualification.")
class ServiceQualification(unittest.TestCase):
    def setUp(self):
        self.assertRegex(RUN, r"^[a-z0-9][a-z0-9-]{0,62}$")
        self.engine = cli.Engine(ENGINE)
        self.engine.binding()

    def command(self, root, action, *options, status=0):
        with redirect_stdout(StringIO()) as stdout:
            result = cli.main([action, "--root", str(root), *options])
        payload = json.loads(stdout.getvalue())
        self.assertEqual(result, status, payload)
        return payload

    def remove(self, root, *scope):
        preview = self.command(root, "remove", *scope)
        return self.command(root, "remove", *scope, "--confirm", preview["confirmation"], "--confirm-exclusive-use")

    @contextmanager
    def isolated(self, product):
        baseline = _snapshot(self.engine)
        print(RUN, ENGINE, product, "baseline", {key: len(value) for key, value in baseline.items()}, flush=True)
        claims = set()
        with TemporaryDirectory(prefix=RUN + "-", dir=TMP) as area:
            parent = Path(area).resolve()
            try:
                yield parent, claims
            finally:
                receipt = parent / "qdrant" / cli.RECEIPT
                if receipt.is_file():
                    claims.add(cli._read_receipt(receipt.parent)["instance"])
                self.cleanup_runtime(baseline, claims)
                names = set(self.engine.call("ps", "--all", "--format", "{{.Names}}").splitlines())
                self.assertFalse(claims & names, "A named test container remains.")
                self.assertFalse(any(self.engine.call("ps", "--all", "--quiet", "--filter",
                                                      f"label={cli.CLAIM}={claim}") for claim in claims),
                                 "A labelled test container remains.")
                self.assertFalse(any(self.engine.volumes(claim) for claim in claims),
                                 "A labelled test volume remains.")
                end = _snapshot(self.engine)
                self.assertFalse({name + "-data" for name in claims} & end["volumes"],
                                 "A named test volume remains.")
                delta = {key: (len(end[key] - ids), len(ids - end[key])) for key, ids in baseline.items()}
                print(RUN, ENGINE, product, "runtime inventory changes (added, removed)", delta, flush=True)
                self.assertFalse(any(added or removed for added, removed in delta.values()),
                                 "Runtime inventory differs from baseline. Reconcile the reported changes separately.")
        self.assertFalse(parent.exists())
        print(RUN, ENGINE, product, "owned runtime resources and run directory absent", flush=True)

    def cleanup_runtime(self, baseline, claims):
        inspect = self.engine.call
        rows = [line.split() for line in
                inspect("ps", "--all", "--no-trunc", "--format", "{{.ID}} {{.Names}}").splitlines()]
        # Clear consumers first. The list includes only fresh, labelled test resources.
        for identifier, name in sorted(rows, key=lambda row: ("client" not in row[1], row[1])):
            if name in claims and identifier not in baseline["containers"]:
                labels = json.loads(inspect("container", "inspect", "--format", "{{json .Config.Labels}}", identifier))
                if cli._owned(labels, name):
                    self.stop_remove(identifier)
        for volume in set(self.engine.volumes()) - baseline["volumes"]:
            name = volume.removesuffix("-data")
            if volume == name + "-data" and name in claims and cli._owned(self.engine.volume(volume)["labels"], name):
                inspect("volume", "rm", volume)

    def stop_remove(self, container):
        state = self.engine.call("container", "inspect", "--format", "{{.State.Status}}", container)
        if state == "running":
            self.engine.call("container", "stop", container)
        self.engine.call("container", "rm", container)

    def container(self, name):
        row, = (row for row in self.engine.containers() if row["name"].lstrip("/") == name)
        return row

    def no_network(self, name):
        row = self.container(name)
        self.assertEqual(row["network"], "none")
        self.assertFalse(row["ports"])
        return row

    def qdrant_request(self, name, method, path, body=None):
        payload = json.dumps(body, separators=(",", ":"), ensure_ascii=True) if body is not None else ""
        wire = self.engine.call("exec", name, "/bin/bash", "-c", HTTP_PROBE, "probe", method, path, payload)
        with HTTPResponse(_Wire(b64decode(wire, validate=True))) as response:
            response.begin()
            return response.status, json.loads(response.read())

    def wait_qdrant(self, name):
        until = time.monotonic() + 35
        while time.monotonic() < until:
            try:
                code, payload = self.qdrant_request(name, "GET", "/")
                if code == 200 and payload["version"] == QDRANT_VERSION:
                    return
            except (cli.InstallationError, ValueError, OSError):
                pass
            time.sleep(0.5)
        self.fail("The isolated Qdrant server did not report the approved version.")

    def point_equals(self, name, point):
        code, reply = self.qdrant_request(name, "GET", "/collections/synthetic/points/7?with_vector=true")
        self.assertEqual(code, 200)
        self.assertEqual({key: reply["result"][key] for key in point}, point)

    def native_launcher(self, root, action, *options, python=sys.executable, installed=False):
        args = [python, "-B", "-I" if installed else "-S", "-m", "craft_app.installer", action]
        if action != "preflight":
            args.extend(["--root", root])
        env = {key: value for key, value in os.environ.items() if not key.startswith("CRAFT_")}
        env["PYTHONPATH"] = str(SRC)
        return [*args, *options], env

    def native_command(self, root, action, *options, python=sys.executable, installed=False, succeeds=True):
        args, env = self.native_launcher(root, action, *options, python=python, installed=installed)
        result = subprocess.run(args,
                                env=env, stdin=subprocess.DEVNULL, capture_output=True, timeout=180)
        if succeeds:
            if result.returncode:
                self.fail(f"Native {action} failed for the disposable installation.")
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0)
        return json.loads(result.stderr.splitlines()[-1])

    def install_native(self, parent, packages=None):
        root = parent / "native"
        if packages:
            wheelhouse, manifest = packages
            config, port = _native_plan(parent)
            preflight = self.native_command(root, "preflight", "--wheelhouse", wheelhouse, "--manifest", manifest)
            self.assertTrue(preflight["preflight"])
            approval = installer.read(manifest)
            self.assertEqual(preflight["wheel_count"], len(approval["wheels"]))
        else:
            wheelhouse, manifest, config, port = _native_inputs(parent)
        result = self.native_command(root, "install", "--wheelhouse", wheelhouse, "--manifest", manifest,
                                     "--config", config, "--probe")
        self.assertTrue(result["probe"])
        state = json.loads((root / "state.json").read_text())
        slot = root / ("slot-" + state["current"]["slot"])
        python = installer.interpreter(slot)
        self.assertTrue(python.is_file())
        self.assertTrue(list((slot / "env").rglob("craft_app/installer.py")))
        if packages:
            self.assertEqual(result["commits"], approval["commits"])
            self.assertEqual(result["bindings"][0]["scope"], "loopback")
            self.assertEqual(result["bindings"][0]["port"], port)
            self.verify_installed_wheels(slot, wheelhouse, approval)
        return root, python, port

    def verify_installed_wheels(self, slot, wheelhouse, approval):
        library = slot / "env"
        checks = {
            "craft_evidence-": ("craft_app/__main__.py", "craft_app/portal.py", "craft_app/installer.py",
                               "craft_app/_installer_uninstall.py", "craft_app/container_service.py"),
            "craft_evidence_shared-": ("craft_shared/network.py", "craft_shared/embeddings.py"),
        }
        for prefix, modules in checks.items():
            filename, = (name for name in approval["wheels"] if name.startswith(prefix))
            with ZipFile(wheelhouse / filename) as wheel:
                for module in modules:
                    installed, = library.rglob(module)
                    self.assertTrue(installed.resolve(strict=True).is_relative_to(library))
                    self.assertEqual(sha256(installed.read_bytes()).digest(), sha256(wheel.read(module)).digest(),
                                     f"Installed module differs from the approved wheel: {module}")

    @contextmanager
    def serving_native(self, root):
        state = installer.read(root / "state.json")
        endpoint = installer._portal(state["current"]["config"])
        args, env = self.native_launcher(root, "serve")
        with subprocess.Popen(args, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL) as worker:
            try:
                deadline = time.monotonic() + 60
                while True:
                    self.assertIsNone(worker.poll(), "The installed portal exited before serving.")
                    try:
                        installer._health(worker, endpoint)
                    except (OSError, ValueError, installer.InstallationError):
                        if time.monotonic() >= deadline:
                            self.fail("The installed portal did not pass the loopback health check.")
                        time.sleep(0.25)
                    else:
                        break
                yield
            finally:
                if worker.poll() is None:
                    try:
                        self.native_command(root, "stop")
                        self.assertEqual(worker.wait(timeout=30), 0)
                    finally:
                        if worker.poll() is None:
                            worker.kill()
                            worker.wait()

    def remove_native(self, root, python, port):
        preview = self.native_command(root, "uninstall", "--all")
        options = ("--all", "--confirm", preview["confirmation"], "--confirm-exclusive-use")
        refusal = self.native_command(root, "uninstall", *options, python=python, installed=True, succeeds=False)
        self.assertIn("independent Python", refusal["error"])
        self.assertTrue(root.exists())
        removed = self.native_command(root, "uninstall", *options)
        self.assertEqual(removed["status"], "removed")
        self.assertEqual(removed["remaining_root_entries"], [])
        self.assertEqual(self.native_command(root, "scan-remnants")["status"], "absent")
        self.assertFalse(os.path.lexists(root))
        with socket.socket() as listener:
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            listener.bind(("127.0.0.1", port))

    @unittest.skipUnless(QDRANT and QDRANT_VERSION, "Supply a pinned local Qdrant image and its version.")
    def test_qdrant_roundtrip_removal_and_native_deinstaller(self):
        with self.isolated("qdrant") as (parent, claims):
            root = parent / "qdrant"
            result = self.command(root, "create", "--engine", ENGINE, "--image", QDRANT,
                                  "--service", "qdrant", "--mode", "MANAGED", "--storage", "volume")
            name = result["instance"]
            claims.add(name)
            self.no_network(name)
            self.command(root, "start")
            self.wait_qdrant(name)
            native, python, port = self.install_native(parent)
            point = {"id": 7, "vector": [1.0, 0.0], "payload": {"sample": "synthetic"}}
            status, _ = self.qdrant_request(name, "PUT", "/collections/synthetic",
                                            {"vectors": {"size": 2, "distance": "Dot"}})
            self.assertEqual(status, 200)
            status, _ = self.qdrant_request(name, "PUT", "/collections/synthetic/points?wait=true",
                                            {"points": [point]})
            self.assertEqual(status, 200)
            self.point_equals(name, point)
            self.command(root, "stop", "--confirm-exclusive-use")
            self.assertEqual(self.remove(root, "--service")["status"], "software-removed-data-retained")
            volume = name + "-data"
            retained_receipt = self.engine.volume(volume)

            reader = RUN + "-qdrant-client-reader"
            claims.add(reader)
            self.engine.call("create", "--pull=never", "--network", "none", "--name", reader,
                             "--label", f"{cli.CLAIM}={reader}", "--mount",
                             f"type=volume,source={volume},target=/qdrant/storage", QDRANT)
            self.no_network(reader)
            self.engine.call("container", "start", reader)
            self.wait_qdrant(reader)
            self.point_equals(reader, point)
            self.command(root, "remove", "--data", status=1)
            self.stop_remove(reader)
            self.assertEqual(self.engine.volume(volume), retained_receipt)
            self.assertEqual(self.remove(root, "--data")["status"], "removed")
            self.assertFalse(root.exists())
            self.assertNotIn(volume, self.engine.volumes())
            result = self.command(root, "scan", "--engine", ENGINE, "--instance", name, status=1)
            self.assertEqual(result["unverified_matches"], {"containers": 0, "volumes": 0})
            self.remove_native(native, python, port)

    @unittest.skipUnless(OLLAMA, "Supply a pinned local Ollama image.")
    def test_shared_ollama_survives_local_declaration_removal(self):
        self.exercise_shared_ollama(("EXISTING", "EXTERNAL", "DISABLED"))

    @unittest.skipUnless(OLLAMA and (WHEELHOUSE or MANIFEST), "Supply a local Ollama image and approved wheels.")
    def test_installed_development_wheels_with_existing_ollama(self):
        self.assertTrue(WHEELHOUSE and MANIFEST, "Supply both the wheelhouse and the approved manifest.")
        self.exercise_shared_ollama(("EXISTING",), (Path(WHEELHOUSE).resolve(), Path(MANIFEST).resolve()))

    def exercise_shared_ollama(self, modes, packages=None):
        with self.isolated("ollama") as (parent, claims):
            name = RUN + "-ollama"
            volume = name + "-data"
            clients = [name + "-client-one", name + "-client-two"]
            claims.update([name, *clients])
            self.engine.call("volume", "create", "--driver", "local", "--label", f"{cli.CLAIM}={name}", volume)
            self.engine.call("create", "--pull=never", "--network", "none", "--name", name,
                             "--label", f"{cli.CLAIM}={name}", "--env", "OLLAMA_HOST=127.0.0.1:11434",
                             "--mount", f"type=volume,source={volume},target=/root/.ollama", OLLAMA, "serve")
            server = self.no_network(name)
            data = self.engine.volume(volume)
            self.engine.call("container", "start", name)
            for client in clients:
                self.engine.call("create", "--pull=never", "--network", f"container:{name}", "--name", client,
                                 "--label", f"{cli.CLAIM}={client}", OLLAMA, "list")
            self.list_models(clients[0], retry=True)
            self.list_models(clients[1])
            native, python, port = self.install_native(parent, packages)
            with self.serving_native(native) if packages else nullcontext():
                for mode in modes:
                    root = parent / mode.lower()
                    self.command(root, "create", "--service", "ollama", "--mode", mode)
                    self.command(root, "remove", "--data", status=1)
                    self.assertEqual(self.remove(root, "--service")["status"], "removed")
                    self.assertFalse(root.exists())
                if packages:
                    for client in clients:
                        self.list_models(client)
            self.remove_native(native, python, port)
            self.assertEqual({entry.name for entry in parent.iterdir()},
                             {"plan.json"} if packages else {"wheels", "manifest.json", "plan.json"})
            for client in clients:
                self.list_models(client)
            current = self.no_network(name)
            self.assertEqual(current["state"], "running")
            self.assertEqual(cli._container_evidence(current), cli._container_evidence(server))
            self.assertEqual(self.engine.volume(volume), data)

    def list_models(self, client, retry=False):
        deadline = time.monotonic() + (30 if retry else 0)
        while True:
            try:
                lines = self.engine.call("container", "start", "--attach", client).splitlines()
                self.assertEqual(len(lines), 1)
                self.assertEqual(lines[0].split(), ["NAME", "ID", "SIZE", "MODIFIED"])
                return
            except cli.InstallationError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.5)


if __name__ == "__main__":
    unittest.main()
