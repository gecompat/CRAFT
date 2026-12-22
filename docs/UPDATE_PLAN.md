# Coordinated update plans

Use the Python planner to preview and coordinate updates to a set of managed
instances. An instance may be a bundle such as one portal installation with
its Shared package. The installer adapter exercises this workflow on dedicated,
stopped [offline probes](INSTALL.md#check-the-packages-without-operator-data).
For managed SQL catalogs on one application host, a live adapter provides the
traffic gate and verifies the data and rights that must survive a version switch.
`InstalledReleaseBackend` uses that gate to switch one existing installer
bundle from its verified local package cache.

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

## Protect a live SQL catalog during a version switch

Provision `MaintenanceGate.create(path, catalog_ids)` once from
`craft_app.update_plan_live`, using the actual SQL catalog store IDs.
Keep the gate, its `.packages` receipt database and the coordinator journal on durable, operator-controlled local
storage outside the installation slots and SQL backups. Protect the directory
with a restrictive ACL on Windows or private ownership and permissions on
Linux. Reopen the existing gate with `MaintenanceGate(path)` after a restart.

Set `CRAFT_MAINTENANCE_GATE` to that file for every managed portal and MCP
worker. Pass the same gate to other managed catalog clients through
`Store.open(..., role="catalog", gate=gate)`. Keep the rights authority
separate. Managed releases must use the same gate, including releases
offered for a return. Application admission fails closed when the configured
gate is missing, unregistered or unreadable.

Wrap the package and configuration backend with
`LiveMaintenanceBackend(gate, deployment, catalogs, check_protection=evidence)`.
Map each changed instance to its `(catalog_store, rights)` pair. Components
that serve the same catalog can share its binding. The package backend
authorizes and checks the exact target and its return path, proves current
schema and configuration compatibility, and verifies the installed release
and health. It must keep its own package transitions exclusive and handle a
repeated quiesce or release call during recovery.

For installed bundles use `SqlProtectionEvidence` from
`craft_app.update_plan_protection`. Assign a dedicated protection database
with its own registered UUID and operator credentials. Construct
`SqlProtectionEvidence(read_receipts, database=..., evidence_id=...)`, with
a fresh connection per call. Provision once with `evidence.initialize(setup)`
in the empty database. Give the controller's receipt login only `CONNECT`
and `SELECT` on `dbo.craft_protection_identity` and
`dbo.craft_protection_receipts`. Keep that login out of the application
environment. Give the independent policy operator's writer the same reads
and `INSERT` and `UPDATE` on the receipts table. The application login
needs access only to its catalog and authority databases.

After review, use `evidence.confirm(writer, authority_store_id, approved_policy)`
with the current issuer, revision, grants, retirements and any memberships,
groups, denials and validity rules. Derive `approved_policy` from the
independently authorized policy record. Keep the receipt database outside
the catalog and authority restore boundary. A confirmation of the same
revision is idempotent when its decisions match. An issuer replacement or
revision rewind requires separate reconciliation. Keep receipts current
through authorized rights changes. Missing or divergent confirmation blocks
the plan. The gate pins the separate SQL authority, receipt and catalog
through opening. Other trusted deployment backends may implement their own
affirmative `verify_rights(instance, current_rights)` verification.

The adapter waits for admitted application operations to finish before
closing traffic. It records the sealed catalog identities and exact SQL
metadata generations and fingerprints. The affected catalogs open together
only after their original data and present protection can be verified.
Unchanged catalogs remain available during the plan. A newer confirmed
generation produced before a separately approved manual return is retained.
An unexpected write or divergent restore during a sealed plan leaves the
catalogs closed and available for operator reconciliation.

Keep all managed catalog access on the application host and route it through
the gate. Direct SQL writers, native restore, schema conversion, and
deployments with workers on multiple hosts require separate orchestration.
The adapter holds the metadata rows stable across software switches and
requires each target to support the existing SQL contract. After any operator
reconciliation, resume the same plan with the gate still closed. Keep current
rights, established generations and the recorded outcome when retrying.

### Switch an installed bundle

Use the installer to provision the initial release. Give the controller
exclusive update access to the private installer root. Provide the same
SQL endpoint, catalog, authority and maintenance gate configuration to the
controller and supervisor. Keep these bindings stable during the plan.

The default adapter uses a stopped installation. It starts temporary
supervised workers for installer and readiness checks, then stops them.
Start the selected generation with the normal installer service command
after the controller returns successfully.

To switch an already serving bundle, use this bootstrap to start its
supervisor in advance with `serve --root ROOT --plan-instance INSTANCE` and construct
`InstalledReleaseBackend(..., live_supervisor=True)`. Use the same
instance name as in the plan. The controller checks the supervisor's live
session, installation generation, SQL bindings and sealed plan before
sending a package switch. That supervisor replaces its own worker using the
recorded configuration. The controller checks the same supervisor and worker
readiness before reopening traffic. An older or differently configured
supervisor cannot accept a planned switch.
Both cached bundles must declare sealed SQL startup readiness. The planner
checks the target and return bundles before closing traffic. Use the base
portal without Knowledge enabled for this workflow.

Stage both target and return bundles in a separate `FilePackageCache`. Use
one bundle as one planner instance. Pass `InstalledReleaseBackend` the
instance, installer root, cache, live catalog store and live authority
store. Supply an operator-controlled `qualifies(artifact, settings)`
function. Return `True` only for an approved artifact qualified for the
exact installer configuration digest, the existing SQL contract and the
configured gate. Use the backend's `observe(instance).settings` to identify
the recorded configuration. Requalify earlier artifacts when current
settings or the supported contract change. Provide the current version rules
and exact plan and rule authorization callbacks.

Use a context per `execute` or `resume` call so the installer control lock
outlives the gate commit. The controller records the intent and confirmed
installer observation for each package switch in the gate's `.packages`
database. After an interruption it checks those receipts against the
observed installer generation. A changed slot without a matching completion
receipt leaves recovery blocked for reconciliation. The adapter verifies the
cached manifest, installed slot seal and supervised startup using the
existing installer. It carries the current installer settings forward
without changing the SQL schema. The same qualification and readiness
checks apply to rollback. Resume with the recorded supervision mode and SQL
binding. If an operator restarts a planned live supervisor, the next
controller call must confirm the new session afresh. Use a single application
host and compatible installer-managed releases.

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
The tests exercise the durable application gate with synthetic SQL store
observations. They cover partial switches, interruption, current protection,
confirmed new data, release and retention. The
installer test builds disposable local wheels and uses the normal installer
provisioning and health checks on loopback. It verifies a return after the
second installer root fails to start its candidate, then shuts down its
own workers and removes temporary resources.

Use `StoppedProbeBackend` only with exclusive ownership of dedicated
synthetic probe roots. It confirms local state and receipt identities,
locks the installer roots, uses the installer to provision the selected
bundles and verifies readiness on stopped roots. Its entire package bundle
is one managed instance. It keeps roots stopped when releasing the
maintenance locks. Use `InstalledReleaseBackend` with
`SqlProtectionEvidence` for installer-managed bundles backed by SQL. The
external-supervisor tests install local fixture wheels, exercise the
running control process and simulate SQL evidence. The sealed startup test
uses the portal code to verify readiness without an admitted search.
The workflow passed against isolated SQL Server 2025 on Windows and Ubuntu
under WSL using synthetic data, the base portal on one application host,
regular portal workers and an explicitly designated supervisor. The gate
stayed closed when a rights withdrawal lacked independent confirmation.
The checks verified resumption after independent confirmation of current
rights and after an interrupted switch.

An earlier Windows resumption failure after package approval was restored
could not be reproduced with the same packages. Its cause remains unknown.
The results cover the tested runs. Reliable resumption across failures,
multi-host operation and production use remain unqualified.
