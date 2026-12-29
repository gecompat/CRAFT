"""Keep one trusted watched delivery's completion in private local storage."""

from contextlib import contextmanager
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re

from .archive import _check_scope, _Denied, _unavailable
from .archive_watched import WatchedCompletion


def _private(directories, files):
    if os.name == "nt":
        from ._windows_setup_acl import private_directories, private_files

        if not (private_directories(*directories) and private_files(*files)):
            raise _Denied("binding")
    else:
        for path in (*directories, *files):
            info = path.lstat()
            if info.st_uid != os.geteuid() or info.st_mode & 0o077:
                raise _Denied("binding")


@dataclass(frozen=True)
class WatchedCompletionArea:
    """Trusted state-directory and lock identities to reuse after restart."""

    directory: Path
    identity: tuple[int, int]
    lock_stamp: tuple[int, ...]

    @classmethod
    def bind(cls, directory):
        from craft_archive import transfer

        with transfer._errors():
            transfer._safe_path(directory)
            identity = transfer._directory(directory)
            lock = directory / "completion.lock"
            stamp = transfer._single(lock)
            _private((directory,), (lock,))
            return cls(directory, identity, stamp)


class WatchedProducer:
    """Write one independently completed raw input's original under current CRAFT rights."""

    def __init__(self, service, assignment, owner, area):
        from craft_archive import transfer

        if (type(assignment) is not service._assignment or assignment.source.parent != service._root
                or not re.fullmatch(r"[a-f0-9]{32}", assignment.key) or assignment.revision is None
                or assignment.mode != "watched" or assignment.action != "inspect"
                or type(owner) is not str or not owner or type(area) is not WatchedCompletionArea):
            raise ValueError("Configure one owner and a complete watched assignment.")
        self._service, self._assignment, self._owner, self._area = service, assignment, owner, area
        transfer._safe_path(assignment.source)
        self._source_parent = transfer._directory(assignment.source.parent)
        self._path = area.directory / "completed.json"

    def _record(self, *args, **kwargs):
        return self._service._record(*args, **kwargs)

    def _completion_data(self, stamp):
        from craft_archive.transfer import _key

        assignment = self._assignment
        binding = _key(["craft-watched-completion-v1", self._service._issuer, self._owner,
                        assignment.key, str(assignment.source), self._source_parent, assignment.rule,
                        assignment.revision, stamp])
        return {"schema": 1, "binding": binding, "stamp": list(stamp)}

    def _read(self, stamp):
        from craft_archive import transfer

        if stamp is None:
            return None
        _private((), (self._path,))
        limit = 1024
        with transfer._open(self._path, "rb") as stream:
            if transfer._descriptor(stream) != stamp:
                raise _Denied("binding")
            raw = stream.read(limit + 1)
            if transfer._descriptor(stream) != stamp or len(raw) > limit:
                raise _Denied("binding")
        record = json.loads(raw)
        source_stamp = tuple(record["stamp"])
        expected = self._completion_data(source_stamp)
        if (len(source_stamp) != 6 or any(type(value) is not int for value in source_stamp)
                or raw != json.dumps(expected).encode("ascii") or transfer._single(self._path) != stamp):
            raise _Denied("binding")
        return WatchedCompletion(self._assignment, self._owner, source_stamp)

    @contextmanager
    def _held(self):
        from craft_archive import transfer

        source = self._assignment.source
        area = self._area
        lock = area.directory / "completion.lock"
        transfer._safe_path(source)
        transfer._safe_path(lock)
        with transfer._read_only_file_lock(lock) as verify_lock:
            def check():
                verify_lock()
                parent, _, identity = transfer._locations(source, source, area.directory)
                if (parent != self._source_parent or identity != area.identity
                        or transfer._single(lock) != area.lock_stamp):
                    raise _Denied("binding")
                _private((source.parent, area.directory), (source, lock))
                return True

            check()
            yield check

    @_unavailable
    def finish(self, token, scope, *, revision, source_stamp):
        """Seal the trusted delivery's explicit SHA and file stamp once. Return whether it was new."""
        from craft_archive import transfer

        _check_scope(scope)
        service, assignment = self._service, self._assignment
        if (type(revision) is not str or revision != assignment.revision or type(source_stamp) is not tuple
                or len(source_stamp) != 6 or any(type(value) is not int for value in source_stamp)):
            raise _Denied("source_revision")
        with self._held() as check_area, service._lock:
            binding = service._watched.get(assignment.key)
            if binding is None or not assignment.matches(binding[0]):
                raise _Denied("binding")
            _, label, check_original = binding
            with service._authority.pinned_with_clock() as (_, state, clock):
                def check():
                    _check_scope(scope)
                    check_area()
                    if transfer._single(assignment.source) != source_stamp:
                        raise _Denied("source_revision")
                    if check_original is not None:
                        current_actor, _, _ = service._resolve(state, token, clock())
                        check_original(current_actor)
                    actor, allowed, _ = service._resolve(state, token, clock())
                    if (actor != self._owner or label not in allowed
                            or check_original is not None and label not in state["grants"][actor]
                            or service._watched.get(assignment.key) is not binding):
                        raise _Denied("access")
                    _check_scope(scope)
                    return True

                check()
                if transfer.inspect_source(assignment.source, authorize=check, integrity=check) != (
                        revision, source_stamp):
                    raise _Denied("source_revision")
                prior = transfer._entry(self._path)
                was_new = prior is None
                if was_new:
                    def check_new():
                        check()
                        if transfer._entry(self._path) is not None:
                            raise _Denied("binding")

                    transfer._replace_record(self._path, self._completion_data(source_stamp), self._area.identity, check_new)
                completed = self._read(transfer._single(self._path) if was_new else prior)
                if completed.source_stamp != source_stamp:
                    raise _Denied("source_revision")
                check()
        _check_scope(scope)
        return was_new

    @_unavailable
    def seal_binding(self, token, scope):
        """Seal the already configured direct inspect label for independent approval."""
        from .archive_watched_binding import binding_original

        return binding_original(self, token, scope, None)

    @_unavailable
    def seal_prepared_binding(self, token, scope, prepared, added):
        """Seal one independently approved pre-grant original and its confirmed Add."""
        from .archive_watched_binding import seal_prepared

        return seal_prepared(self, token, scope, prepared, added)

    @_unavailable
    def restore_binding(self, token, scope, approved):
        """Reopen only a separately attested and still authorized local binding."""
        from .archive_watched_binding import binding_original, WatchedBindingOriginal

        if type(approved) is not WatchedBindingOriginal:
            raise _Denied("binding")
        binding_original(self, token, scope, approved)

    @contextmanager
    def pin_completion(self, reference):
        """Supply a local point lookup under the producer lease, without re-entering Authority."""
        from craft_archive import transfer

        if reference != self._assignment.key:
            yield lambda: None
            return
        with self._held() as check:
            stamp = transfer._entry(self._path)

            def read():
                check()
                if transfer._entry(self._path) != stamp:
                    raise _Denied("binding")
                completed = self._read(stamp)
                if completed is not None and transfer._single(completed.assignment.source) != completed.source_stamp:
                    raise _Denied("source_revision")
                return completed

            yield read
