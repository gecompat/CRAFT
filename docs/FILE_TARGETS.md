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

The receipt attests file preparation. The coordinator must reserve order and version identifiers durably across destinations, enforce authorization and commit the active reference. It must keep that reference and the target associated with the version. Changing routing applies to subsequent reservations. After an uncertain attempt, reconcile the original reservation on its original target. Readers must use the exact confirmed version. If a checked read fails, withhold that version. An abruptly terminated writer can leave a private staging entry, including a hard-link alias of a final version. Before authorized cleanup, verify ownership and confirm that no writer still uses the entry. Unlink only the abandoned staging name. Truncating or overwriting its contents can damage the linked version.

## Qualify a destination

Set `qualified=True` only after verifying the destination's access controls, exclusive management, host and mount identity, stable file identifiers, protection of staged and stored data, hard-link behavior without replacement, and persistence guarantees. The adapter checks root identity within each instance, rejects directory redirection and probes hard-link creation before streaming a new payload. It flushes file contents and, on POSIX, the containing directory. The checks rely on exclusive control of the configured paths and on storage implementations honoring the tested operations. Verify persistence across interruption on each target, including Windows and mounted shares. In particular, reconnecting a share must never substitute an unqualified destination. There is no copy fallback when a target lacks the required capabilities.

To exercise application restart on Windows or Linux, install the two local packages as described in the [pilot guide](PILOT.md#install-the-two-packages) and run:

```sh
python -B tests/test_file_publication.py FilePublicationRestartTests -v
```

By default, the tests use local temporary directories. To exercise a share, set `CRAFT_TEST_PUBLICATION_ROOT` to a new, empty test directory on an approved share. Each case creates and removes its own disposable children. The synthetic metadata catalog stays in a local temporary directory and uses a SQLite implementation of the test store contract.

The client exits abruptly after reservation, during staging, after creating the final hard link and after committing the active reference. Each retry runs in a new process. The checks cover replay with and without the source stream, preservation of the active reference, duplicate activation, conflicting files and corrupted contents. A process exit leaves the connection and the storage service available for the next client.

SMB or NFS qualification requires effective access checks for both the share and the filesystem, including ownership, directory ancestry and exclusive control of the output. It also requires redirection, caching, disconnection, durability, backup and recovery checks on the intended platforms. Deployment checks must cover the coordinating service, the production metadata store, the share and the recovery boundary together.

## Publish a version through the metadata store

`craft_app.file_publication.FilePublications` binds a file adapter to the catalog's
existing `Store.load` and `Store.commit` operations. Its file registry contains
opaque identifiers, provenance, sizes, digests and activation state. Document
bytes and their encoded forms flow directly from the input stream to the file
adapter. File names and storage roots come from trusted configuration.

Use the coordinator from a trusted request boundary. Authenticate the current
caller there and pass a policy callable with the signature
`allowed_targets(state, action, order) -> frozenset[str]`. It must admit the exact
object, source revision, module, data kind, purpose, protection scope and target
for that caller. It must return an empty set when there is no current decision.
`state` is the metadata snapshot used for admission. Policy changes recorded in
the same store cause a concurrent publication to retry its comparison against
current state. When policy comes from an independent authority, the caller must
apply that authority's request and generation rules at the integration boundary.

1. Create a `FileOrder` using opaque catalog identifiers, the expected currently
   active order ID (or `None` for the first version), the exact size and the
   lowercase SHA-256 digest of the supplied bytes.
2. Call `reserve(order)` before opening the payload stream. The store records a
   pending reservation with its original target, rule and revision. Reusing an
   order or object/version with conflicting input is rejected. Publishing a new
   revision keeps the existing object in the same source, module, purpose and
   protection scope.
3. Call `publish(order, stream)`. The adapter verifies the recorded version and
   the store atomically changes the active reference only if the order still has
   the required predecessor and the policy permits publication. Competing
   results with the same predecessor can leave isolated file versions. The
   winning active reference is the only one readers can use.
4. Call `read_active(object_id)` at a new authorized request boundary.
   `read_active(object_id, rebuild=True)` asks separately for rebuild permission
   and reads the same verified bytes for an index builder.

A lost file or metadata acknowledgement can be reconciled by calling
`publish(order)` with the original reservation. If a valid file version was
stored, the call can complete without reopening the source stream. If the file
is missing before activation, provide the original verified stream. If an
active version is missing or damaged, withhold it and use the recovery process.
A stale order cannot replace a later publication. The file adapter and catalog
use independent transactions. This module leaves ownership checks and the
authoritative deletion of isolated versions to a separate cleanup operation.

Trusted backup tooling can call `recovery_manifest()` to obtain the registry and
its digest. Keep the current expected digest separately under an authorized
recovery process. Restore the corresponding external version files first. Then
call `recover(manifest, expected_digest=operator_confirmed_digest)` on the fresh
catalog to verify the whole published version chain, the external files and
current recovery permission before committing the registry. An incomplete
restore or obsolete confirmation fails before changing the registry. Rebuild
search indexes from individually authorized reads after recovery. Keep the
latest access decisions independently available during a restore.

The optional SQL contract check in `tests/test_file_publication.py` accepts a
fresh disposable SQL `Store` and an empty disposable file output directory through
`exercise_sql_publication(store, root)`. The caller owns provisioning and cleanup.
