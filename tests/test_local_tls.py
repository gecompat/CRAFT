import json
from pathlib import Path
import ssl
import tempfile
import unittest

from craft_app.local_tls import setup
from craft_app.gateway import load_config


class LocalTLS(unittest.TestCase):
    def test_setup_rotation_and_no_overwrite(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            for name in ("first", "next"):
                folder = root / name
                tls = setup(folder, "127.0.0.1", 8181, "portal.test")
                plan = load_config(folder / "network.json")
                self.assertEqual(plan["external_url"], "https://portal.test:8181")
                self.assertEqual(plan["tls"], tls)
                ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER).load_cert_chain(**tls)
                cert = Path(tls["certfile"]).read_bytes()
                with self.assertRaises(FileExistsError):
                    setup(folder, "127.0.0.1", 8181)
                self.assertEqual(Path(tls["certfile"]).read_bytes(), cert)
                self.assertNotIn("PRIVATE KEY", json.dumps(plan))
            self.assertNotEqual((root / "first/portal.pem").read_bytes(), cert)

    def test_failure_removes_only_new_files(self):
        with tempfile.TemporaryDirectory() as tmp:
            folder = Path(tmp) / "new"
            with self.assertRaises(ValueError):
                setup(folder, "127.0.0.1", 65536)
            self.assertFalse(folder.exists())
