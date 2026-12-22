"""Use the provisioned model pool in the verified authority database."""

from contextlib import contextmanager
from threading import TIMEOUT_MAX
from time import monotonic
from typing import Callable, Iterator

from craft_shared.distributed import DistributedGovernor, SqlPool
from craft_shared.governor import Lease

from .pool import _ACQUIRE


_MIXED_MODE_GUARD = _ACQUIRE.replace("'Exclusive'", "'Shared'")


class DistributedSqlGovernor(DistributedGovernor):
    def __init__(self, connect: Callable, *, verify: Callable | None = None):
        pool = SqlPool(connect, "model", verify=verify)
        with pool.transaction():
            # Confirm the pool exists before the application starts serving.
            pass
        super().__init__(pool)
        self._connect = connect
        self._verify = verify

    @contextmanager
    def slot(self, attempt_id: str, *, kind: str, allowed: Callable[[], bool],
             timeout: float = 60) -> Iterator[Lease]:
        if type(timeout) not in (int, float) or not 0 <= timeout <= TIMEOUT_MAX:
            raise ValueError("Invalid timeout")
        started = monotonic()
        connection = self._connect()
        try:
            connection.autocommit(True)
            with connection.cursor() as cursor:
                if self._verify is not None:
                    self._verify(cursor)
                cursor.execute(_MIXED_MODE_GUARD, (0,))
                if cursor.fetchone()[0] not in (0, 1):
                    raise RuntimeError("The legacy SQL model lock is unavailable")
                remaining = timeout - (monotonic() - started)
                if timeout and remaining <= 0:
                    raise TimeoutError("Slot wait expired")
                with super().slot(attempt_id, kind=kind, allowed=allowed,
                                  timeout=max(0, remaining)) as lease:
                    yield lease
        finally:
            # The compatibility guard is owned by this dedicated session.
            connection.close()
