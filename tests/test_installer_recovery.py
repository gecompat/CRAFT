"""Opt-in offline update failure after the running portal has released its listener."""

from base64 import urlsafe_b64encode
from hashlib import sha256
import json
import os
from pathlib import Path
import queue
import socket
import subprocess
import sys
import tempfile
import threading
import unittest
from uuid import uuid4
from zipfile import ZipFile

from craft_app._installer_packages import _copy_verified, _index, read
from craft_app.installer import _health


_VERSION = "9999.0.dev1"
_WORKER = """
from importlib.metadata import version
import json
from pathlib import Path
import socket
import sys

from craft_shared.network import configure_socket


def main():
    if "--probe" not in sys.argv or "--supervised" not in sys.argv:
        return 2
    path = Path(sys.argv[sys.argv.index("--config") + 1]).resolve()
    area = path.parent.parent
    if area.name != RUN:
        return 2
    endpoint, = json.loads(path.read_text(encoding="utf-8"))["services"]
    if endpoint != {"name": "portal", "bind": "127.0.0.1", "port": PORT}:
        return 2
    with socket.socket() as listener:
        configure_socket(listener)
        listener.bind(("127.0.0.1", PORT))
        # A bind alone may succeed alongside an existing reusable socket.
        listener.listen(1)
        with (area / "handover.json").open("x", encoding="ascii") as proof:
            json.dump([version("craft-evidence"), listener.getsockname()[1]], proof)
    return 17


if __name__ == "__main__":
    sys.exit(main())
"""


def _wheel(directory, run, port):
    """Create a valid importable wheel that fails only during supervised startup."""
    stem = f"craft_evidence-{_VERSION}"
    info = stem + ".dist-info"
    target = directory / f"{stem}-py3-none-any.whl"
    files = {
        "craft_app/__init__.py": "",
        "craft_app/__main__.py": f"RUN = {run!r}\nPORT = {port}\n" + _WORKER,
        f"{info}/METADATA": ("Metadata-Version: 2.1\nName: craft-evidence\n"
                             f"Version: {_VERSION}\nRequires-Dist: craft-evidence-shared\n\n"),
        f"{info}/WHEEL": ("Wheel-Version: 1.0\nGenerator: synthetic-test\n"
                          "Root-Is-Purelib: true\nTag: py3-none-any\n\n"),
    }
    records = []
    with ZipFile(target, "x") as archive:
        for name, text in files.items():
            data = text.encode("ascii")
            checksum = urlsafe_b64encode(sha256(data).digest()).rstrip(b"=").decode("ascii")
            archive.writestr(name, data)
            records.append(f"{name},sha256={checksum},{len(data)}\n")
        records.append(f"{info}/RECORD,,\n")
        archive.writestr(f"{info}/RECORD", "".join(records))
    return target


def _candidate(area, source, approved, port):
    directory = area / "candidate"
    directory.mkdir()
    manifest = _index(read(approved))
    wheels = {}
    for filename, digest in manifest["wheels"].items():
        copy = directory / filename
        name, _ = _copy_verified(source / filename, copy, digest)
        if name in {"craft-evidence", "craft-knowledge"}:
            copy.unlink()
        else:
            wheels[filename] = digest
    app = _wheel(directory, area.name, port)
    digest = sha256(app.read_bytes()).hexdigest()
    wheels[app.name] = digest
    commits = {"craft-evidence": digest[:40],
               "craft-evidence-shared": manifest["commits"]["craft-evidence-shared"]}
    candidate = area / "candidate.json"
    candidate.write_text(json.dumps(dict(schema=1, release="synthetic-failure",
                                         commits=commits, wheels=wheels)), encoding="ascii")
    return directory, candidate


@unittest.skipUnless(os.getenv("CRAFT_TEST_WHEELHOUSE") and os.getenv("CRAFT_TEST_MANIFEST"),
                     "Supply approved target wheels and manifest for the offline recovery test")
class RecoveryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix=f"recovery-{uuid4().hex}-")
        self.addCleanup(temp.cleanup)
        self.area = Path(temp.name).resolve()
        self.root = self.area / "root"
        self.env = {k: v for k, v in os.environ.items()
                    if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR",
                                     "PATHEXT", "SYSTEMDRIVE", "LANG", "LC_ALL", "COMSPEC"}}
        self.env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")

    def cli(self, action, *options):
        return [sys.executable, "-B", "-S", "-m", "craft_app.installer", action,
                "--root", self.root, *options]

    def invoke(self, action, *options, succeeds=True):
        result = subprocess.run(self.cli(action, *options), env=self.env, cwd=self.area,
                                stdin=subprocess.DEVNULL, capture_output=True,
                                timeout=600 if action in ("install", "update") else 60)
        if succeeds:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertEqual(result.returncode, 1)
        return json.loads(result.stderr)["error"]

    def stop(self):
        try:
            if self.server.poll() is None:
                self.invoke("stop")
                self.server.wait(timeout=30)
        finally:
            if self.server.poll() is None:
                self.server.kill()
                self.server.wait(timeout=30)
            self.reader.join(timeout=10)
            self.server.stdout.close()
        self.assertFalse(self.reader.is_alive())
        self.assertEqual(self.server.returncode, 0)

    def serve(self):
        self.server = subprocess.Popen(self.cli("serve"), env=self.env, cwd=self.area,
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.DEVNULL)
        ready = queue.Queue()
        self.reader = threading.Thread(target=lambda: ready.put(self.server.stdout.readline(256)),
                                       daemon=True)
        self.addCleanup(self.stop)
        self.reader.start()
        self.assertEqual(json.loads(ready.get(timeout=120)), {"ready": True})

    def test_failed_candidate_restores_live_generation(self):
        source = Path(os.environ["CRAFT_TEST_WHEELHOUSE"]).resolve()
        approved = Path(os.environ["CRAFT_TEST_MANIFEST"]).resolve()
        with socket.socket() as probe:
            probe.bind(("127.0.0.1", 0))
            port = probe.getsockname()[1]
        endpoint = dict(name="portal", bind="127.0.0.1", port=port)
        plan = self.area / "plan.json"
        plan.write_text(json.dumps(dict(schema=1, services=[endpoint])), encoding="ascii")
        initial = self.invoke("install", "--wheelhouse", source, "--manifest", approved,
                              "--config", plan, "--probe")
        self.assertTrue(initial["probe"])
        self.assertNotEqual(initial["versions"]["craft-evidence"], _VERSION)
        directory, candidate = _candidate(self.area, source, approved, port)
        self.serve()
        _health(self.server, endpoint)
        before = self.invoke("status")
        self.assertTrue(before["running"])
        state = self.root / "state.json"
        committed = state.read_bytes()
        slots = set(self.root.glob("slot-*"))
        proof = self.area / "handover.json"
        self.assertFalse(proof.exists())

        error = self.invoke("update", "--wheelhouse", directory, "--manifest", candidate,
                            succeeds=False)
        self.assertTrue(proof.is_file(), "The candidate never took over the original listener")
        self.assertEqual(read(proof), [_VERSION, port])
        self.assertIn("Previous service restored", error)
        self.assertEqual(state.read_bytes(), committed)
        self.assertEqual(set(self.root.glob("slot-*")), slots)
        self.assertFalse((self.root / "staging.json").exists())
        self.assertEqual(self.invoke("status"), before)
        _health(self.server, endpoint)
