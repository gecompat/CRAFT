"""Verify offline package qualification through the installer CLI."""

from base64 import urlsafe_b64encode
from contextlib import redirect_stderr, redirect_stdout
from hashlib import sha256
from io import StringIO
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

from craft_app import installer
from craft_app._installer_packages import provision
from craft_app._installer_preflight import preflight


class PreflightTests(unittest.TestCase):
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

    def snapshot(self):
        return {path.relative_to(self.area): path.read_bytes() if path.is_file() else None
                for path in self.area.rglob("*")}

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
