"""Combine per-process scheduling with one SQL Server session-owned model slot."""

from concurrent.futures import CancelledError, ThreadPoolExecutor
from contextlib import contextmanager
from math import ceil
from threading import Event, Lock
from time import monotonic
from typing import Callable, Iterator

from craft_shared.governor import Governor, Lease
from craft_shared.request import RequestScope, _Admission


_ACQUIRE = """
    DECLARE @result int;
    EXEC @result = sys.sp_getapplock
        @Resource = N'craft_model_slot', @LockMode = 'Exclusive',
        @LockOwner = 'Session', @LockTimeout = %s;
    SELECT @result;
"""
_RELEASE = """
    DECLARE @result int;
    EXEC @result = sys.sp_releaseapplock
        @Resource = N'craft_model_slot', @LockOwner = 'Session';
    SELECT @result;
"""
_POOL_TABLE = "SELECT OBJECT_ID(N'dbo.craft_resource_pool', N'U')"
_DISTRIBUTED_MODE = "SELECT 1 FROM dbo.craft_resource_pool WHERE pool_id = N'model'"


def _check_legacy(cursor):
    cursor.execute(_POOL_TABLE)
    if cursor.fetchone()[0] is not None:
        cursor.execute(_DISTRIBUTED_MODE)
        if cursor.fetchone() is not None:
            raise RuntimeError("The authority is configured for distributed model work")


class SqlGovernor(Governor):
    """Use a fresh dedicated connection per lease in the same coordination DB.

    Priority and fairness apply locally. The session lock enforces the global
    capacity of one. Use finite connection and query timeouts in the factory.
    """

    def __init__(self, connect: Callable, *, verify: Callable | None = None):
        super().__init__(capacity=1)
        self._connect = connect
        self._verify = verify
        self._contended = Event()

    def _acquire(self, cursor, lease: Lease, deadline: float, immediate: bool):
        while True:
            remaining = deadline - monotonic()
            if remaining <= 0 and not immediate:
                raise TimeoutError("Model slot wait expired")
            # Short waits allow cancellation and delivery checks while blocked.
            wait_ms = 0 if immediate else min(250, ceil(remaining * 1000))
            cursor.execute(_ACQUIRE, (wait_ms,))
            result = cursor.fetchone()[0]
            if result in (0, 1):
                return
            if result == -2:
                raise CancelledError()
            if result != -1:
                raise RuntimeError("Model slot acquisition failed")
            self._contended.set()
            if immediate or monotonic() >= deadline:
                raise TimeoutError("Model slot wait expired")
            lease.check()

    @contextmanager
    def slot(self, attempt_id: str, *, kind: str, allowed: Callable[[], bool],
             timeout: float = 60) -> Iterator[Lease]:
        started = monotonic()
        # Shared's pinned admission marker distinguishes an unstarted job from
        # work already in progress. This adapter has a second queue in SQL.
        pending = isinstance(allowed, _Admission)
        guard = (lambda: True) if pending else allowed
        with super().slot(attempt_id, kind=kind, allowed=guard, timeout=timeout) as lease:
            deadline = started + timeout
            connection = self._connect()
            try:
                connection.autocommit(True)
                with connection.cursor() as cursor:
                    if self._verify is not None:
                        self._verify(cursor)
                    self._acquire(cursor, lease, deadline, timeout == 0)
                    try:
                        _check_legacy(cursor)
                        lease.check()
                        if timeout and monotonic() >= deadline:
                            raise TimeoutError("Model slot wait expired")
                        if pending:
                            if allowed() is not True:
                                raise PermissionError("Access denied")
                            lease.check()
                        yield lease
                    finally:
                        cursor.execute(_RELEASE)
                        if cursor.fetchone()[0] != 0:
                            raise RuntimeError("Model slot release failed")
            finally:
                connection.close()


def model_governor(connect, *, verify, mode="legacy"):
    if mode == "legacy":
        return SqlGovernor(connect, verify=verify)
    if mode == "distributed":
        from .distributed_pool import DistributedSqlGovernor

        return DistributedSqlGovernor(connect, verify=verify)
    raise ValueError("Unknown model pool mode")


def check_pool(connect: Callable) -> dict:
    """Exercise two independent sessions in both scheduling classes within 30 s."""
    started = monotonic()
    deadline = started + 30
    background, foreground = SqlGovernor(connect), SqlGovernor(connect)
    permitted = Event()
    permitted.set()
    counter = Lock()
    active = maximum = completed = 0

    class WorkerFailure(Exception):
        pass

    def remaining():
        seconds = deadline - monotonic()
        if seconds <= 0:
            raise TimeoutError("Pool probe exceeded its budget")
        return seconds

    def wait(event):
        if not event.wait(remaining()):
            raise TimeoutError("Missing contention evidence")

    @contextmanager
    def running():
        nonlocal active, maximum
        with counter:
            active += 1
            maximum = max(maximum, active)
        try:
            yield
        finally:
            with counter:
                active -= 1

    def holder(ready, fail):
        nonlocal completed
        with background.slot("failure" if fail else "background", kind="background",
                             allowed=lambda: True, timeout=remaining()):
            with running():
                ready.set()
                wait(foreground._contended)
                if fail:
                    permitted.clear()
                    raise WorkerFailure()
                with counter:
                    completed += 1

    def contender(ready, blocked):
        nonlocal completed
        wait(ready)
        with RequestScope() as scope, foreground.slot(
            "blocked" if blocked else "recovery", kind="interactive",
            allowed=scope.guard(permitted.is_set), timeout=remaining()
        ):
            with running():
                if blocked:
                    raise RuntimeError("Unavailable route entered the model slot")
                with counter:
                    completed += 1

    with ThreadPoolExecutor(2) as workers:
        for fail in (True, False):
            foreground._contended.clear()
            ready = Event()
            first = workers.submit(holder, ready, fail)
            second = workers.submit(contender, ready, fail)
            try:
                first.result(remaining())
            except WorkerFailure:
                if not fail:
                    raise
            else:
                if fail:
                    raise RuntimeError("Expected worker failure was missing")
            try:
                second.result(remaining())
            except PermissionError:
                if not fail:
                    raise
            else:
                if fail:
                    raise RuntimeError("Expected permission denial was missing")
            permitted.set()

    remaining()
    if maximum != 1 or active or completed != 2 or background.active or foreground.active:
        raise RuntimeError("Pool probe did not recover cleanly")
    return {"max_active": maximum, "route_blocked": True, "failure_released": True,
            "completed": completed, "elapsed_seconds": monotonic() - started}
