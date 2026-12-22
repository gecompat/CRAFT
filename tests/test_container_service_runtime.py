"""Opt-in smoke test against an operator-selected, reachable local engine."""

import contextlib
from io import StringIO
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
import unittest

from craft_app import container_service as cli


ENV_ENGINE = os.environ.get("CRAFT_TEST_CONTAINER_ENGINE")
ENV_IMAGE = os.environ.get("CRAFT_TEST_CONTAINER_IMAGE")
RUN = os.environ.get("CRAFT_TEST_CONTAINER_RUN")


@unittest.skipUnless(ENV_ENGINE and ENV_IMAGE and RUN, "Requires a local engine, cached Python image and run ID.")
class ContainerEngineSmoke(unittest.TestCase):
    def invoke(self, action, root, *args, expected=0):
        with contextlib.redirect_stdout(StringIO()) as output:
            status = cli.main([action, "--root", str(root), *args])
        payload = json.loads(output.getvalue())
        self.assertEqual(status, expected, payload)
        return payload

    def inventory(self, engine):
        return {key: set(engine.call(*args).splitlines()) for key, args in {
            "containers": ("ps", "-aq", "--no-trunc"),
            "volumes": ("volume", "ls", "-q"),
            "images": ("image", "ls", "--no-trunc", "--format", "{{.ID}}"),
            "networks": ("network", "ls", "--no-trunc", "--format", "{{.ID}}"),
        }.items()}

    def clean(self, engine, baseline, root, helper, claims):
        receipt = root / cli.RECEIPT
        claims.add(helper)
        if receipt.is_file():
            claims.add(cli._read_receipt(root)["instance"])
        for line in engine.call("ps", "--all", "--no-trunc", "--format", "{{.ID}} {{.Names}}").splitlines():
            identifier, name = line.split()
            if identifier not in baseline["containers"] and name in claims:
                labels = engine.call("container", "inspect", "--format", "{{json .Config.Labels}}", identifier)
                if cli._owned(json.loads(labels), name):
                    state = engine.call("container", "inspect", "--format", "{{.State.Status}}", identifier)
                    if state == "running":
                        engine.call("container", "stop", identifier)
                    engine.call("container", "rm", identifier)
        for name in claims - {helper}:
            volume = name + "-data"
            if volume in engine.volumes() and volume not in baseline["volumes"]:
                if cli._owned(engine.volume(volume)["labels"], name):
                    engine.call("volume", "rm", volume)

    def test_isolated_volume_and_bind(self):
        self.assertRegex(RUN, re.compile(r"^[a-z0-9][a-z0-9-]{0,62}$"))
        engine = cli.Engine(ENV_ENGINE)
        baseline = self.inventory(engine)
        print(f"{RUN} {ENV_ENGINE} baseline " + str({key: len(value) for key, value in baseline.items()}))
        try:
            with TemporaryDirectory(prefix=RUN + "-", dir=os.environ.get("CRAFT_TEST_CONTAINER_TMP")) as tmp:
                parent = Path(tmp)
                for storage in ("volume", "bind"):
                    with self.subTest(storage=storage):
                        root = parent / storage
                        helper = RUN + "-" + storage + "-consumer"
                        claims = set()
                        try:
                            self.exercise(engine, root, helper, storage, claims)
                        finally:
                            self.clean(engine, baseline, root, helper, claims)
            self.assertFalse(parent.exists())
        finally:
            end = self.inventory(engine)
            self.assertEqual({key: (len(end[key] - value), len(value - end[key])) for key, value in baseline.items()},
                             dict.fromkeys(baseline, (0, 0)))
            print(f"{RUN} {ENV_ENGINE} engine inventory equal after cleanup")

    def exercise(self, engine, root, helper, storage, claims):
        created = self.invoke("create", root, "--mode", "MANAGED", "--service", "qdrant",
                              "--engine", ENV_ENGINE, "--image", ENV_IMAGE, "--storage", storage)
        instance = created["instance"]
        claims.add(instance)
        row = next(item for item in engine.containers() if item["name"].lstrip("/") == instance)
        self.assertEqual(row["network"], "none")
        self.assertFalse(row["ports"])
        self.assertEqual(len(row["mounts"]), 1)
        source = instance + "-data" if storage == "volume" else str(root / "data")
        seed = f"type={storage},source={source},target=/synthetic"
        image = engine.image(ENV_IMAGE)["id"]
        engine.call("create", "--pull=never", "--name", helper, "--label", f"{cli.CLAIM}={helper}",
                    "--network", "none", "--mount", seed, image, "python", "-c",
                    "from pathlib import Path; Path('/synthetic/payload').write_text('synthetic')")
        engine.call("start", "--attach", helper)
        if storage == "bind":
            self.assertEqual((root / "data" / "payload").read_text(), "synthetic")
        self.invoke("remove", root, "--service", "--data", expected=1)
        engine.call("container", "rm", helper)
        service_preview = self.invoke("remove", root, "--service")
        if storage == "volume":
            retained = self.invoke("remove", root, "--service", "--confirm", service_preview["confirmation"],
                                   "--confirm-exclusive-use")
            self.assertEqual(retained["status"], "software-removed-data-retained")
            verify = engine.call("run", "--rm", "--pull=never", "--name", helper, "--network", "none",
                                 "--label", f"{cli.CLAIM}={helper}", "--mount", seed + ",readonly",
                                 image, "python", "-c", "print(open('/synthetic/payload').read())")
            self.assertEqual(verify, "synthetic")
            scope = ("--data",)
        else:
            scope = ("--service", "--data")
        preview = self.invoke("remove", root, *scope)
        if storage == "bind":
            (root / "data" / "payload").write_text("another synthetic value")
            self.invoke("remove", root, *scope, "--confirm", preview["confirmation"],
                        "--confirm-exclusive-use", expected=1)
            preview = self.invoke("remove", root, *scope)
        result = self.invoke("remove", root, *scope, "--confirm", preview["confirmation"],
                             "--confirm-exclusive-use")
        self.assertEqual(result["status"], "removed")
        self.assertFalse(root.exists())
        self.assertNotIn(instance + "-data", engine.volumes())
        self.assertFalse(any(row["name"].lstrip("/") == instance for row in engine.containers()))
        followup = self.invoke("scan", root, "--engine", ENV_ENGINE, "--instance", instance, expected=1)
        self.assertEqual(followup["unverified_matches"], {"containers": 0, "volumes": 0})


if __name__ == "__main__":
    unittest.main()
