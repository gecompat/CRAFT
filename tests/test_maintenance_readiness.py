import socket
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app import portal
from craft_app.service import Catalog, Rights, _authority
from craft_app.store import Store
from craft_app.update_plan import PlanError
from craft_app.update_plan_live import MaintenanceGate, _observation
from test_update_plan_live import FixtureStore


class SealedPortalStartupTests(unittest.TestCase):
    def test_only_readiness_uses_sealed_evidence(self):
        with TemporaryDirectory(prefix="sealed-portal-") as directory:
            root = Path(directory).resolve()
            catalog_id, authority_id = str(uuid4()), str(uuid4())
            gate = MaintenanceGate.create(root / "gate", [catalog_id])
            catalog = FixtureStore(catalog_id, "catalog", gate)
            rights = Rights(FixtureStore(authority_id, "authority"))
            rights.change("synthetic_reader", ["page"])
            ticket = rights.issue("synthetic_reader")
            service = Catalog(catalog, rights, root)
            bind = socket.inet_ntoa(socket.INADDR_LOOPBACK.to_bytes(4, "big"))
            with socket.socket() as reservation:
                reservation.bind((bind, 0))
                config = {"schema": 1, "services": [
                    {"name": "portal", "bind": bind, "port": reservation.getsockname()[1]}]}
            with patch.object(service, "search", side_effect=[{"hits": [], "partial": False}, PermissionError()]) as search:
                with portal.serve(service, ticket, config=config, supervised_startup=True):
                    self.assertEqual(search.call_count, 2)

            authority = rights.store.load()
            generation, data = catalog.load()
            evidence = _observation(catalog, rights.store, generation, data, _authority(authority[1]), "portal")

            from contextlib import nullcontext
            gate._seal(SimpleNamespace(key="synthetic", fingerprint="synthetic-plan"), {catalog_id},
                       lambda: nullcontext({"portal": evidence}))
            with patch.object(service, "search", side_effect=AssertionError("Sealed startup searched")) as search:
                with portal.serve(service, ticket, config=config, supervised_startup=True):
                    with self.assertRaises(PermissionError):
                        with catalog.request(rights.store, ticket, action="open"):
                            self.fail("A sealed portal admitted a request.")
                with self.assertRaises(PermissionError):
                    portal.serve(service, "invalid", config=config, supervised_startup=True)
                self.assertEqual(rights.store.load(), authority)
                Store.commit(catalog, generation, {"unexpected": True})
                with self.assertRaisesRegex(PlanError, "catalog generation changed"):
                    portal.serve(service, ticket, config=config, supervised_startup=True)
                search.assert_not_called()
