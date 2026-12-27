"""Exercise the session protocol using a synthetic connection and a real mutex."""

import os
import unittest
from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import contextmanager
from inspect import signature
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event, Lock
from time import monotonic_ns
from unittest.mock import MagicMock, Mock, patch

from craft_app import __main__ as app
from craft_app.accounts import LocalAccounts
from craft_app.distributed_pool import DistributedSqlGovernor
from craft_app.pool import SqlGovernor, check_pool, model_governor
from craft_app.update_plan_live import MaintenanceGate
from craft_shared.distributed import DistributedGovernor, SqlPool
from craft_shared.request import RequestScope, admission
from craft_shared.resources import ResourceHost, ResourcePool


class Database:
    def __init__(self):
        self.lock = Lock()
        self.sessions = []
        self.after_acquire = None
        self.fail_release = False
        self.acquire_error = None
        self.distributed = False

    def connect(self):
        session = Session(self)
        self.sessions.append(session)
        return session


class Session:
    def __init__(self, database):
        self.database = database
        self.held = self.closed = self.released = False
        self.result = None

    def autocommit(self, value):
        if value is not True:
            raise AssertionError("Session lock must not hold an open transaction")

    def cursor(self):
        return self

    def __enter__(self):
        return self

    def __exit__(self, *args):
        pass

    def execute(self, sql, parameters=()):
        if "OBJECT_ID" in sql:
            self.result = 1 if self.database.distributed else None
            return
        if "pool_id = N'model'" in sql:
            self.result = 1
            return
        if "@LockOwner = 'Session'" not in sql or "craft_model_slot" not in sql:
            raise AssertionError("Incorrect session scope")
        if "sp_getapplock" in sql and ("'Exclusive'" in sql or "'Shared'" in sql):
            if self.database.acquire_error is not None:
                self.result = self.database.acquire_error
                return
            self.held = self.database.lock.acquire(timeout=parameters[0] / 1000)
            self.result = 0 if self.held else -1
            if self.held and self.database.after_acquire:
                self.database.after_acquire()
        elif "sp_releaseapplock" in sql and self.held:
            if self.database.fail_release:
                self.result = -999
                return
            self.database.lock.release()
            self.held = False
            self.released = True
            self.result = 0
        else:
            raise AssertionError("Unexpected session command")

    def fetchone(self):
        return (self.result,)

    def close(self):
        if self.held:
            self.database.lock.release()
            self.held = False
        self.closed = True


class SessionPoolTests(unittest.TestCase):
    def test_startup_binds_pool_to_authority_for_token_and_local_identity(self):
        for mode, governor_type in ((None, SqlGovernor), ("distributed", DistributedSqlGovernor)):
            with self.subTest(mode=mode), TemporaryDirectory(prefix="w1ag07-gate-") as directory:
                self.check_startup(Path(directory), mode, governor_type)

    def check_startup(self, directory, mode, governor_type):
        authority, catalog = app.Store(), app.Store()
        authority._identity, catalog._identity = "authority-id", "catalog-id"
        rights = app.Rights(authority)
        accounts = LocalAccounts(rights, verified_os_identity=lambda: ("test", "synthetic-subject"))
        password = "Synthetic example passphrase"
        actor = accounts.provision("synthetic-reader", "Synthetic reader", password)
        accounts.link_os("synthetic-reader", password)
        rights.change(actor, ["sample"])
        gate_path = directory / "gate.sqlite3"
        settings = {"CRAFT_AUTH_DB": "Authority", "CRAFT_AUTH_DB_ID": authority._identity,
                    "CRAFT_DB": "Catalog", "CRAFT_DB_ID": catalog._identity,
                    "CRAFT_SOURCE": str(directory), "CRAFT_MAINTENANCE_GATE": str(gate_path)}
        if mode is not None:
            settings["CRAFT_MODEL_POOL"] = mode
        else:
            settings["CRAFT_TOKEN"] = accounts.sign_in("synthetic-reader", password)
        connection = MagicMock()
        cursor = connection.cursor.return_value.__enter__.return_value
        cursor.fetchone.side_effect = [(0,), ('{"version":1}', 0)]
        connect_authority = Mock(return_value=connection)
        connect_catalog = Mock(side_effect=AssertionError("Pool used the catalog connection"))

        def authenticate(opened_rights):
            self.assertIs(opened_rights.store, authority)
            return LocalAccounts(opened_rights, verified_os_identity=lambda: (
                "test", "synthetic-subject")).sign_in_from_os()

        with patch.dict(os.environ, settings, clear=True), patch.object(
            app, "connection_factory", side_effect={"Authority": connect_authority,
                                                   "Catalog": connect_catalog}.__getitem__
        ), patch.object(app.Store, "open", side_effect=[authority, catalog]) as open_store, patch.object(
            authority, "_verify_connection"
        ) as verify, patch.object(app, "load_model", return_value=None), patch.object(
            app.Rights, "check", autospec=True, side_effect=app.Rights.check
        ) as check:
            service, token = app._session(False, authenticate=authenticate if mode else None)
            if mode:
                check.assert_not_called()
                verify.assert_called_once_with(cursor)
                connection.close.assert_called_once_with()
            else:
                self.assertEqual(token, settings["CRAFT_TOKEN"])
                check.assert_called_once_with(service.rights, token)
                connect_authority.assert_not_called()
            self.assertEqual(service.rights.session(token)[0], actor)
            self.assertIsInstance(service.governor, governor_type)
            self.assertIs(service.governor._connect, connect_authority)
            self.assertIs(service.governor._verify, verify)
            first, second = open_store.call_args_list
            self.assertEqual(first.args, (connect_authority,))
            self.assertEqual(first.kwargs, {"database": "Authority", "store_id": authority._identity,
                                            "role": "authority"})
            self.assertEqual(second.args, (connect_catalog,))
            gate = second.kwargs["gate"]
            self.assertIsInstance(gate, MaintenanceGate)
            self.assertEqual(gate.path, gate_path)
            self.assertEqual(second.kwargs, {"database": "Catalog", "store_id": catalog._identity,
                                             "role": "catalog", "gate": gate})
            self.assertFalse(gate_path.exists())


class DistributedRouteTests(unittest.TestCase):
    def setUp(self):
        self.database = Database()
        self.database.distributed = True
        self.state = {"version": 1, "attempts": {}, "capacity": 1, "min": 0, "max": 1,
                      "burst": 0, "next": 0, "capacity_controller": "controller"}
        self.seen = set()

        @contextmanager
        def pool_transaction(_pool):
            def register(attempt):
                self.assertNotIn(attempt, self.seen)
                self.seen.add(attempt)

            yield self.state, monotonic_ns() // 1_000_000, register

        patcher = patch.object(SqlPool, "transaction", pool_transaction)
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self):
        self.assertEqual(self.state["attempts"], {})
        self.assertFalse(self.database.lock.locked())
        self.assertTrue(all(session.closed for session in self.database.sessions))

    def test_existing_callers_need_no_optional_keywords(self):
        governor = DistributedSqlGovernor(self.database.connect)
        with governor.slot("plain", kind="interactive", allowed=lambda: True, timeout=0) as lease:
            self.assertTrue(self.database.lock.locked())
            lease.check()
        self.state["capacity"] = 0
        with self.assertRaises(TimeoutError), governor.slot(
            "busy", kind="interactive", allowed=self.fail, timeout=0
        ):
            self.fail("An immediate request waited for capacity")

    @unittest.skipIf("live_route" in signature(DistributedGovernor.slot).parameters,
                     "Requires Shared without live routing")
    def test_older_shared_rejects_explicit_features_before_opening_sql(self):
        with self.assertRaisesRegex(RuntimeError, "Capacity control requires"):
            DistributedSqlGovernor(self.database.connect, capacity_controller="controller")
        governor = DistributedSqlGovernor(self.database.connect)
        with self.assertRaisesRegex(RuntimeError, "Live routing requires"), governor.slot(
            "unsupported", kind="interactive", allowed=self.fail, live_route=lambda: True
        ):
            self.fail("An unsupported live route admitted work")
        self.assertEqual(self.database.sessions, [])
        self.assertEqual(self.seen, set())

    @unittest.skipUnless("distributed" in signature(ResourcePool).parameters,
                         "Requires Shared with distributed resource pools")
    def test_resource_host_revokes_and_returns_claim_without_bypassing_mixed_lock(self):
        verify = Mock()
        governor = DistributedSqlGovernor(self.database.connect, verify=verify, capacity_controller="controller")
        pool = ResourcePool(1, distributed=governor)
        owner = ResourceHost({"model": pool}, {"search": "model"})
        source = ResourceHost({}, {})
        owner.configure_sharing(offer=True, receive=False)
        source.configure_sharing(offer=False, receive=True)
        allowed = Mock(return_value=True)
        broker_route = Event()
        broker_route.set()

        with self.database.lock, self.assertRaisesRegex(RuntimeError, "legacy SQL model lock"), owner.slot(
            "search", "blocked", source=source, kind="interactive", allowed=allowed, live_route=broker_route.is_set
        ):
            self.fail("A distributed request overlapped the exclusive lock")
        self.assertEqual(self.seen, set())
        allowed.assert_not_called()

        with self.assertRaises(PermissionError), owner.slot(
            "search", "running", source=source, kind="interactive",
            allowed=admission(allowed), live_route=broker_route.is_set
        ) as lease:
            self.assertTrue(self.database.lock.locked())
            self.assertEqual(governor.active, 1)
            broker_route.clear()
            lease.check()
        allowed.assert_called_once_with()
        self.assertEqual(governor.active, 0)
        self.assertFalse(self.database.lock.locked())
        self.assertEqual(verify.call_count, 2)

        legacy = SqlGovernor(self.database.connect)
        with self.assertRaisesRegex(RuntimeError, "configured for distributed"), legacy.slot(
            "legacy", kind="interactive", allowed=lambda: True, timeout=0
        ):
            self.fail("Legacy worker used a distributed pool")
        with owner.slot("search", "next", kind="interactive", allowed=lambda: True):
            self.assertEqual(governor.active, 1)

    @unittest.skipUnless("distributed" in signature(ResourcePool).parameters,
                         "Requires Shared with distributed resource pools")
    def test_resource_host_rechecks_route_before_admission_at_zero_capacity(self):
        governor = DistributedSqlGovernor(self.database.connect, capacity_controller="controller")
        reader = DistributedSqlGovernor(self.database.connect)
        pool = ResourcePool(1, distributed=governor)
        with self.assertRaises(PermissionError):
            ResourcePool(1, distributed=reader).update_load(1)
        self.assertEqual(pool.update_load(1).capacity, 0)
        owner = ResourceHost({"model": pool}, {"search": "model"})
        # The host accepts the initial route. Shared checks it again while waiting.
        live_route = Mock(side_effect=(True, False))
        allowed = Mock(return_value=True)
        with self.assertRaises(PermissionError), owner.slot(
            "search", "waiting", kind="interactive", allowed=admission(allowed), live_route=live_route
        ):
            self.fail("A revoked route admitted work")
        self.assertIn("waiting", self.seen)
        allowed.assert_not_called()
        self.assertEqual(governor.active, 0)
        self.assertFalse(self.database.lock.locked())
        self.assertEqual(pool.update_load(0).capacity, 1)


class SqlGovernorTests(unittest.TestCase):
    def setUp(self):
        self.database = Database()
        self.governor = SqlGovernor(self.database.connect)

    def tearDown(self):
        self.assertEqual(self.governor.active, 0)
        self.assertFalse(self.database.lock.locked())
        self.assertTrue(all(session.closed for session in self.database.sessions))

    def slot(self, key, timeout=2, allowed=lambda: True):
        return self.governor.slot(key, kind="interactive", timeout=timeout, allowed=allowed)

    def test_recheck_after_acquire_blocks_unavailable_route(self):
        permitted = Event()
        permitted.set()
        self.database.after_acquire = permitted.clear
        with RequestScope() as scope, self.assertRaises(PermissionError):
            with self.slot("blocked", allowed=scope.guard(permitted.is_set)):
                self.fail("Unavailable route was used")
        self.assertTrue(self.database.sessions[0].released)

    def test_new_job_decides_once_after_both_queues_and_again_on_restart(self):
        decisions = []
        permitted = Event()
        permitted.set()

        def decide():
            self.assertTrue(self.database.lock.locked())
            decisions.append(permitted.is_set())
            return decisions[-1]

        check = admission(decide)
        self.database.after_acquire = permitted.clear
        with self.assertRaises(PermissionError):
            with self.slot("first", allowed=check):
                self.fail("An expired grant admitted new work")
        self.database.after_acquire = permitted.set
        with self.slot("next", allowed=check) as lease:
            permitted.clear()
            lease.check()
            lease.check()
        self.database.after_acquire = None
        with self.assertRaises(PermissionError):
            with self.slot("restart", allowed=check):
                self.fail("A restarted job reused the old decision")
        self.assertEqual(decisions, [False, True, False])

    def test_timeout_does_not_admit_a_waiting_job(self):
        with self.database.lock, self.assertRaises(TimeoutError):
            with self.slot("pending", timeout=0, allowed=admission(self.fail)):
                self.fail("Busy slot admitted new work")

    def test_busy_slot_timeout_does_not_release_another_session(self):
        with self.database.lock:
            for index, timeout in enumerate((0, 0.02)):
                with self.assertRaises(TimeoutError):
                    with self.slot(str(index), timeout=timeout):
                        self.fail("Concurrent work ran")
                self.assertTrue(self.database.lock.locked())
                self.assertFalse(self.database.sessions[-1].released)
        with self.slot("retry", timeout=0):
            self.assertTrue(self.database.lock.locked())

    def test_worker_failure_and_release_failure_both_close_session(self):
        with self.assertRaises(ArithmeticError):
            with self.slot("failure"):
                raise ArithmeticError()
        self.assertTrue(self.database.sessions[-1].released)
        self.database.fail_release = True
        with self.assertRaisesRegex(RuntimeError, "release"):
            with self.slot("release"):
                pass
        self.assertTrue(self.database.sessions[-1].closed)
        self.database.fail_release = False
        with self.slot("recovered"):
            self.assertTrue(self.database.lock.locked())

    def test_acquisition_error_and_cancellation(self):
        for result, error in ((-999, RuntimeError), (-3, RuntimeError), (-2, CancelledError)):
            self.database.acquire_error = result
            with self.assertRaises(error):
                with self.slot(str(result)):
                    self.fail("Failed acquisition ran")
            self.assertFalse(self.database.sessions[-1].released)

    def test_cancellation_while_waiting_for_server(self):
        def run():
            with self.slot("cancel"):
                self.fail("Cancelled work ran")

        with ThreadPoolExecutor(1) as pool, self.database.lock:
            future = pool.submit(run)
            self.assertTrue(self.governor._contended.wait(1))
            self.assertTrue(self.governor.cancel("cancel"))
            with self.assertRaises(CancelledError):
                future.result(1)

    def test_two_independent_governors_recover(self):
        report = check_pool(self.database.connect)
        self.assertEqual(report["max_active"], 1)
        self.assertEqual(report["completed"], 2)
        self.assertTrue(report["failure_released"] and report["route_blocked"])
        self.assertLess(report["elapsed_seconds"], 30)
        self.assertEqual(len(self.database.sessions), 4)

    def test_legacy_rejects_provisioned_distributed_pool(self):
        self.database.distributed = True
        with self.assertRaises(RuntimeError), self.slot("legacy"):
            self.fail("Legacy worker used a distributed pool")
        self.assertTrue(self.database.sessions[0].released)

    def test_unknown_mode_is_rejected(self):
        with self.assertRaises(ValueError):
            model_governor(self.database.connect, verify=None, mode="typo")

    def test_distributed_slot_rejects_an_existing_legacy_lock(self):
        @contextmanager
        def provisioned_pool(_pool):
            yield {"capacity": 1}, 0, None

        with patch("craft_app.distributed_pool.SqlPool.transaction", provisioned_pool):
            distributed = model_governor(self.database.connect, verify=None, mode="distributed")
        self.assertIsInstance(distributed, DistributedSqlGovernor)
        with self.database.lock, self.assertRaises(RuntimeError), distributed.slot(
            "distributed", timeout=1, kind="background", allowed=self.fail
        ):
            self.fail("Distributed worker overlapped a legacy lock")

    def test_distributed_configuration_unavailable_fails_closed(self):
        with patch("craft_app.distributed_pool.SqlPool.transaction",
                   side_effect=RuntimeError("unavailable")):
            with self.assertRaisesRegex(RuntimeError, "unavailable"):
                model_governor(self.database.connect, verify=None, mode="distributed")
