"""Opt-in package test. Supply an approved target-specific manifest and wheelhouse."""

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

from craft_app.installer import _health, interpreter


@unittest.skipUnless(os.getenv("CRAFT_TEST_WHEELHOUSE") or os.getenv("CRAFT_TEST_MANIFEST"),
                     "Supply approved target wheels and manifest for the offline package test")
class PackageTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix=f"installer-{uuid4().hex}-")
        self.addCleanup(tmp.cleanup)
        self.area = Path(tmp.name).resolve()
        self.root = self.area / "root"
        self.plan = self.area / "plan.json"
        self.env = {k: v for k, v in os.environ.items() if not k.startswith("CRAFT_")}
        self.env["PYTHONPATH"] = str(Path(__file__).resolve().parents[1] / "src")
        self.env["CRAFT_TOKEN"] = "synthetic-redaction-check"
        self.manifest = Path(os.environ["CRAFT_TEST_MANIFEST"]).resolve()
        self.packages = ("--wheelhouse", Path(os.environ["CRAFT_TEST_WHEELHOUSE"]).resolve(),
                         "--manifest", self.manifest)

    def cli(self, action, *options):
        # The bootstrap interpreter cannot import site packages.
        return [sys.executable, "-B", "-S", "-m", "craft_app.installer", action,
                "--root", self.root, *options]

    def invoke(self, action, *options, succeeds=True):
        result = subprocess.run(self.cli(action, *options), env=self.env, timeout=600,
                                stdin=subprocess.DEVNULL, capture_output=True)
        self.assertNotIn(b"synthetic-redaction-check", result.stdout + result.stderr)
        if succeeds:
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)
        self.assertNotEqual(result.returncode, 0)
        return json.loads(result.stderr.splitlines()[-1])["error"]

    def check_direct_modes(self, endpoint):
        # Generate the certificate inside the installed environment, not bootstrap.
        state = json.loads((self.root / "state.json").read_text())
        slot = self.root / ("slot-" + state["current"]["slot"])
        directory = self.area / "tls"
        subprocess.run([interpreter(slot), "-I", "-B", "-m", "craft_app.local_tls",
                        directory, "--host", "portal.example", "--bind", endpoint["bind"],
                        "--port", str(endpoint["port"])], check=True, timeout=30,
                       env=self.env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        path = directory / "network.json"
        tls = json.loads(path.read_text())
        configured = self.invoke("configure", "--config", path)
        self.assertTrue(configured["tls"])
        self.assertFalse(configured["proxy"] or configured["lan_http"])
        self.assertEqual(self.invoke("status"), configured)
        _health(self.server, endpoint, tls)

        # A mismatched certificate must restore the verified TLS generation.
        invalid = dict(tls, external_url=f"https://other.example:{endpoint['port']}")
        self.plan.write_text(json.dumps(invalid))
        self.invoke("configure", "--config", self.plan, succeeds=False)
        self.assertEqual(self.invoke("status"), configured)
        _health(self.server, endpoint, tls)

        lan = {"schema": 1, "services": [endpoint], "lan_http_acknowledged": True,
               "external_url": f"http://localhost:{endpoint['port']}"}
        self.plan.write_text(json.dumps(lan))
        changed = self.invoke("configure", "--config", self.plan)
        self.assertTrue(changed["lan_http"])
        self.assertFalse(changed["tls"] or changed["proxy"])
        _health(self.server, endpoint, lan)
        self.assertTrue(self.invoke("rollback")["tls"])
        self.assertTrue(self.invoke("restart")["tls"])
        _health(self.server, endpoint, tls)

    def stop(self):
        if self.server.poll() is None:
            try:
                self.invoke("stop")
                self.server.wait(timeout=30)
            finally:
                if self.server.poll() is None:
                    self.server.kill()
                    self.server.wait()
        self.server.stdout.close()

    def serve(self):
        self.server = subprocess.Popen(self.cli("serve"), env=self.env, stdin=subprocess.DEVNULL,
                                       stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
        self.addCleanup(self.stop)
        startup = queue.Queue()
        thread = threading.Thread(target=lambda: startup.put(self.server.stdout.readline(256)))
        thread.start()
        self.assertEqual(json.loads(startup.get(timeout=120)), {"ready": True})
        thread.join()

    def test_installed_cycle(self):
        with socket.socket() as available, socket.socket() as occupied:
            for sock in (available, occupied):
                sock.bind(("127.0.0.1", 0))
                sock.listen()
            port = available.getsockname()[1]
            other = occupied.getsockname()[1]
            available.close()
            endpoint = {"name": "portal", "bind": "127.0.0.1", "port": port}
            self.plan.write_text(json.dumps({"schema": 0, "bind": "127.0.0.1", "port": port}))
            initial = self.invoke("install", *self.packages, "--config", self.plan, "--probe")
            self.assertTrue(initial["probe"])
            self.assertFalse(initial["running"])
            self.assertEqual(initial["bindings"][0]["port"], port)
            approved = json.loads(self.manifest.read_text(encoding="utf-8-sig"))
            self.assertEqual(initial["commits"], approved["commits"])
            self.serve()
            _health(self.server, endpoint)
            self.assertTrue(self.invoke("restart")["running"])
            self.plan.write_text(json.dumps({"schema": 1, "services": [dict(endpoint, port=other)]}))
            blocked = self.invoke("configure", "--config", self.plan, succeeds=False)
            self.assertIn(str(other), blocked)
            self.assertEqual(occupied.getsockname()[1], other)
            _health(self.server, endpoint)
            self.assertEqual(self.invoke("status")["generation"], 1)
            plan = {"schema": 1, "services": [endpoint], "external_url": "https://example.org/app",
                    "trusted_proxy": "127.0.0.1"}
            if "craft-knowledge" in approved["commits"]:
                plan["modules"] = ["knowledge"]
            self.plan.write_text(json.dumps(plan))
            self.invoke("configure", "--config", self.plan, succeeds=False)
            configured = self.invoke("configure", "--config", self.plan, "--confirm-proxy")
            self.assertEqual(configured["modules"], plan.get("modules", []))
            self.assertTrue(configured["proxy"])
            updated = self.invoke("update", *self.packages)
            self.assertEqual(updated["generation"], 3)
            self.assertEqual(updated["bindings"], initial["bindings"])
            self.assertTrue(updated["proxy"])
            self.invoke("rollback", succeeds=False)
            self.assertEqual(self.invoke("rollback", "--confirm-proxy")["generation"], 4)
            self.assertTrue(self.invoke("restart")["running"])
            _health(self.server, endpoint)
            exported = self.area / "export.json"
            self.invoke("export", "--config", exported)
            self.assertEqual(json.loads(exported.read_text()), plan)
            self.invoke("export", "--config", exported, succeeds=False)
            self.stop()
            self.assertEqual(self.server.returncode, 0)
            self.assertFalse(self.invoke("status")["running"])
            self.serve()
            _health(self.server, endpoint)
            self.check_direct_modes(endpoint)
            self.stop()
            self.root = self.area / "restored"
            restored = self.invoke("install", *self.packages, "--config", exported,
                                   "--probe", "--confirm-proxy")
            self.assertEqual(restored["bindings"], initial["bindings"])
            self.assertTrue(restored["proxy"])
            with socket.socket() as released:
                if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):
                    released.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
                else:
                    released.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                released.bind(("127.0.0.1", port))
