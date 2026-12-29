"""Acknowledge one completed raw file through a trusted watched producer."""

from dataclasses import dataclass
import re

from .archive import _check_scope, _Denied


@dataclass(frozen=True, repr=False)
class WatchedCompletion:
    """The producer's exact assignment, owner and confirmed physical revision."""

    assignment: object
    owner: str
    source_stamp: tuple[int, ...]


def acknowledge(service, token, reference, scope, journal, pin_completion, reconcile):
    from craft_archive import transfer
    from craft_archive.intake import Pending
    from craft_archive.watched import WatchedIntake, WatchedJournal

    _check_scope(scope)
    if (type(reference) is not str or not re.fullmatch(r"[a-f0-9]{32}", reference)
            or type(reconcile) is not bool or type(journal) is not WatchedJournal):
        raise _Denied("input")

    # The producer lease precedes the service lock, Authority pin and receipt journal.
    with pin_completion(reference) as read_completion, service._lock:
        binding = service._watched.get(reference)
        if binding is None:
            raise _Denied("binding")
        assignment, grant, check_original = binding

        with service._authority.pinned_with_clock() as (_, state, clock):
            actor, _, _ = service._resolve(state, token, clock())

            def check_access():
                _check_scope(scope)
                if check_original is not None:
                    check_original(actor)
                current_actor, allowed, _ = service._resolve(state, token, clock())
                _check_scope(scope)
                if (current_actor != actor or grant not in allowed
                        or check_original is not None and grant not in state["grants"][actor]
                        or service._watched.get(reference) is not binding):
                    raise _Denied("access")

            def completed():
                original = read_completion()
                if (type(original) is not WatchedCompletion or original.owner != actor
                        or not assignment.matches(original.assignment)
                        or type(original.source_stamp) is not tuple
                        or any(type(value) is not int for value in original.source_stamp)):
                    raise _Denied("binding")
                return original

            check_access()
            original = completed()

            def check():
                check_access()
                if completed().source_stamp != original.source_stamp:
                    raise _Denied("binding")
                check_access()
                if transfer._single(assignment.source) != original.source_stamp:
                    raise _Denied("source_revision")
                _check_scope(scope)
                return True

            owner = f"{service._issuer}:{actor}"
            intake = WatchedIntake(
                lambda key: assignment if key == reference else None,
                lambda reader, candidate, actions: reader == owner and assignment.matches(candidate)
                and actions == ("inspect",) and check(),
                journal,
            )
            check()
            try:
                accepted = (intake.reconcile if reconcile else intake.observe)(owner, reference)
            except Pending:
                raise _Denied("source_revision") from None
            except transfer.CopyError:
                raise _Denied("receipt_unconfirmed") from None
            check()
            if accepted.receipt.source_stamp != original.source_stamp:
                raise _Denied("source_revision")
    _check_scope(scope)
    return {"reference": accepted.reference, "new": accepted.new}
