# File targets

CRAFT can use the routing and file adapter in `craft_app.file_targets` to prepare an immutable file version in an approved local directory or a mounted file share. Original files, fragments and copies in any encoding belong in file storage. This adapter has no SQL connection or binary storage path.

A route starts with a default. An override may constrain the module, source and data kind. A matching rule that constrains a strict superset of another matching rule's fields takes precedence. If equally applicable rules remain, routing fails. The winning rule can choose a target by byte ranges. Each minimum is inclusive and each maximum is exclusive. A missing maximum leaves the range unbounded. Outside a configured range, the rule's ordinary target applies. A file with an unknown length must wait for an exact size. A selected target must appear in the coordinator's current allowed set, and an unavailable or unsupported target stops the operation.

## Prepare and read a version

The coordinator supplies the immutable configuration revision, rule identifiers and allowed targets. It determines the allowed set for the given source, purpose and protection scope before calling the adapter. Use dedicated output roots managed exclusively by cooperating CRAFT writers. Other principals must have no authority to alter these paths, their ancestors or staged and stored versions. Source trees and database directories cannot serve as output roots.

```python
from hashlib import sha256
from io import BytesIO

from craft_app.file_targets import FileRequest, FileVersion, FileStore

# Provided by the coordinator after policy evaluation and version reservation.
# routes is a FileRoutes instance with qualified deployment-configured targets.
payload = b"synthetic file data"
selection = routes.select(FileRequest(
    module="archive",
    source="synthetic",
    data_kind="original",
    size=len(payload),
    allowed_targets=frozenset({"approved-output"}),
))
store = FileStore(selection.target)
version = FileVersion("synthetic-order", "synthetic-object", "v1", sha256(payload).hexdigest())
receipt = store.prepare(selection, version, BytesIO(payload))

# The coordinator records the receipt and changes the active reference only
# after checking the exact reservation, access decision, predecessor and generation.
# On an authorized read, pass the recorded receipt for the active version.
assert store.read(receipt) == payload
```

The selection records the configuration revision, winning rule, matched size range and target. The on-disk header binds the order, object, version, target, size, digest and rule revision. The adapter derives filenames from object and version identifiers. Callers supply no relative paths. It writes and flushes a private staging file, verifies its bytes, installs the final entry without overwriting an existing version and verifies the final entry before returning the receipt. A failed or interrupted operation may leave a version awaiting reconciliation. Retrying the exact reservation with the same payload verifies an existing entry and returns the same receipt. A conflicting order, rule revision or payload for an existing version fails. Verified reads recheck the complete content before returning bytes. Callers should bound file sizes for the read path because it returns the complete verified payload in memory.

The receipt attests file preparation. The coordinator must reserve order and version identifiers durably across destinations, enforce authorization and commit the active reference. It must keep that reference and the target associated with the version. Changing routing applies to subsequent reservations. After an uncertain attempt, reconcile the original reservation on its original target. Readers must use the exact confirmed version. If a checked read fails, withhold that version. A process killed during staging can leave a private stage file. Leave it isolated for ownership and usage checks before an authorized cleanup.

## Qualify a destination

Set `qualified=True` only after verifying the destination's access controls, exclusive management, host and mount identity, stable file identifiers, protection of staged and stored data, hard-link behavior without replacement, and persistence guarantees. The adapter checks root identity within each instance, rejects directory redirection and probes hard-link creation before streaming a new payload. It flushes file contents and, on POSIX, the containing directory. The checks rely on exclusive control of the configured paths and on storage implementations honoring the tested operations. Verify persistence across interruption on each target, including Windows and mounted shares. In particular, reconnecting a share must never substitute an unqualified destination. There is no copy fallback when a target lacks the required capabilities.

Local tests use synthetic directories for both configuration kinds. Actual SMB or NFS qualification still requires permission, redirection, caching, disconnection, durability, backup and recovery checks on the intended platforms. End-to-end checks for reservation, active-reference switching, restart, restore and coordinated orphan removal belong to the integrating service.
