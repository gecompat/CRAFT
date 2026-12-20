"""Exercise the session protocol using a synthetic connection and a real mutex."""

import unittest
from concurrent.futures import CancelledError, ThreadPoolExecutor
from threading import Event, Lock

from craft_app.pool import SqlGovernor, check_pool
from craft_shared.request import RequestScope, admission


class Database:
    def __init__(self):
        self.lock = Lock()
        self.sessions = []
        self.after_acquire = None
        self.fail_release = False
        self.acquire_error = None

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
        if "@LockOwner = 'Session'" not in sql or "craft_model_slot" not in sql:
            raise AssertionError("Incorrect session scope")
        if "sp_getapplock" in sql and "@LockMode = 'Exclusive'" in sql:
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
