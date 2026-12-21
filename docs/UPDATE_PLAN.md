# Coordinated update plans

Use the Python planner to preview and coordinate updates to a set of managed
instances. An instance may be a bundle such as one portal installation with
its Shared package. The installer adapter exercises this workflow on dedicated,
stopped [offline probes](INSTALL.md#check-the-packages-without-operator-data).
Live application integrations need the maintenance and recovery capabilities
described below.

## Preview and approve the plan

Give `build_plan` the confirmed installed releases, known available releases
and current version rules. Request exact versions for the instances you
intend to change. Each release identifies an independently approved artifact
and lists the compatible versions of its required instances. Use a release
sequence from the approved catalog for comparisons with earlier versions.
The preview orders required providers before their dependents and checks
compatibility with unchanged instances. It reports an unavailable,
restricted or incompatible dependency before a switch.

Show the planned steps to the approver. Include before and after versions,
which changes were requested or required, the release impacts, the order
and the artifacts needed for the return path. The maintenance backend
must authorize the exact plan fingerprint under current permissions. The
journal stores the approved specification and binds its operation key to
that fingerprint.

A pause, a pinned version or a skipped release can block a requested or
required change. `known_updates` reads supplied catalog metadata and reports
known newer releases and security fixes alongside the applicable restrictions.
The caller applies its update procedure when deciding whether to check a
remote catalog or request a download.

## Execute and recover

Use one dedicated, access-controlled directory per managed installation.
The coordinator serializes execution with a kernel lock and stores progress
in SQLite. Use local storage that supports kernel locks and durable writes.
Keep the directory private with file ownership and permissions on Linux
or a restrictive ACL on Windows. The backend supplies opaque evidence markers
for the journal. Keep credentials, raw configuration and application records
out of those markers.

A maintenance backend provides the following guarantees.

1. Authorize the specific plan. Check package origin, current restrictions,
   compatibility, required privileges and recovery evidence for every step
   and its return path. Recheck current policy immediately before each
   state-changing operation. An unavailable check raises an error.
2. Quiesce the affected functions before committing a software switch.
   Confirm that requests have drained or reached a durable checkpoint.
   Keep the gate closed across a process restart and while recovery is
   blocked. Verify the gate at the operation boundary. Protect the managed
   installations against writers that bypass the coordinator.
3. Return a live observation of the approved artifact, exact generation,
   schema and authoritative markers for confirmed settings, data and
   protection decisions. Include current withdrawals, denials and deletes
   in protection evidence. A valid marker attests to the current recorded
   state. An empty marker blocks execution. Capture or reconcile newer
   confirmed changes before a return and prove that the target can retain
   and enforce them. Verify the generation and this evidence atomically
   at each change.
4. Identify the effects of a begun operation by its key and confirmed live
   state. Return `untouched`, `requires-rollback` or `restored` only with
   evidence for that classification. A partly applied step can require
   rollback even when its release label is unchanged.
5. Check the combined versions, configuration, schema, data, protection
   and readiness before opening affected functions. On release, make a
   fresh check and open the gate as a single backend operation. Use the
   plan key to recognize an already completed release when the journal
   has the release intent and the process restarted.

The coordinator records the start of each switch before calling the backend.
A switch failure stops later changes. The coordinator checks the full return
path before starting any inverse operation and restores the affected instances
in reverse step order. This includes any effects of the failed step. After
the controller stops during a plan, call `resume` to recover the recorded
specification. The coordinator checks the actual effects of each started
operation before attempting another change. Missing evidence leaves the plan
open and prevents another plan from starting. The caller can correct the
condition and resume the same plan. The result reports the failure and the
outcome of the return path independently.

To select an earlier version, supply the chosen instance as `manual_return`.
The same plan, approval, current-evidence and recovery checks apply. After
a successful return, the result proposes skipping the version left behind.
Call `set_skipped` only on an explicit authorized decision to apply or remove
a skip. A proposal, declined suggestion or unanswered prompt requires no
settings operation. The backend supplies current pause and pin settings.

## Select and retain installation packages

An installer bundle consists of an approved manifest and its wheelhouse.
`WheelBundle.check` binds it to the independently approved manifest digest
and invokes installer preflight. Preflight checks hashes and local
compatibility without importing the wheels. Keep the approved inputs
protected through provisioning. Use `select_bundle` with a repository
adapter to check a local package. If it is missing, the caller can explicitly
select a single approved source for retrieval. The function checks today's
artifact and source rules and verifies the returned bundle. In offline
operation, supply the required package locally before attempting a switch.

The retention default keeps the installed version and the two most recent
predecessors per instance, with no age limit. An instance can override any
setting. Deleting its override exposes the current installation default.
`resolve_retention` exposes the effective values and their origins.
Marked packages, packages needed by an unfinished plan or another return
path and packages whose use is unclear are kept independently of these
settings.

Run cleanup through `UpdateCoordinator.prune_packages` to protect artifacts
for the active plan. The cache adapter supplies a snapshot of all referenced
packages and effective, permitted policies. Before deleting, it must compare
the expected revision under its own cache lock, including identity,
authorization, current package use and all protection reasons. Actual
download, cache storage and eviction are responsibilities of the repository
and cache adapters.

## Exercise the installer connection

From the repository root with `src` on the Python import path, run
`python -B -m unittest discover -s tests -p "test_update_plan*.py"`.
The tests model current protection decisions and confirmed new data,
partially applied operations, interruption, release and retention. The
installer test builds disposable local wheels and uses the normal installer
provisioning and health checks on loopback. It verifies a return after the
second installer root fails to start its candidate, then shuts down its
own workers and removes temporary resources.

Use `StoppedProbeBackend` only with exclusive ownership of dedicated
synthetic probe roots. It confirms local state and receipt identities,
locks the installer roots, uses the installer to provision the selected
bundles and verifies readiness on stopped roots. Its entire package bundle
is one managed instance. It keeps roots stopped when releasing the
maintenance locks. The installer has no live write gate or production
database, settings and authorization reconciliation for a combined plan.
Those integrations require a maintenance backend and separate end-to-end
verification.
