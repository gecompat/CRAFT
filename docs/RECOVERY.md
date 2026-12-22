# Search and recovery in the PDF pilot

The [pilot](PILOT.md) uses a bounded catalog and a separate rights store. The catalog holds metadata up to 20 MiB in a single versioned JSON state. The operator keeps original PDFs separately. Model weights are supplied locally.

## How to interpret results

The exact path checks ordered lines. The semantic path embeds a question separately per available profile. Hybrid search also uses full-text matches. Rank fusion uses a constant of 60. Ties across partitions are reranked from permitted text in one temporary vector space. Stored incompatible vectors are never compared. Reranking consumes additional inference but does not rebuild the stored document index. The test transformation reverses coordinates. It does not qualify different model families.

The HTTP and MCP adapters share authorization logic. The operator supplies `CRAFT_SOURCE` and a short-lived `CRAFT_TOKEN` to an individual session. The pilot starts both adapters automatically. The portal uses a random loopback port and the MCP reference client uses protocol 2025-11-25. Clients cannot select another user in a query.

## When access changes

Each PDF search or page open binds current permissions and published source revisions together once in storage. [SQL search](SEARCH.md) selects candidates within that set before ranking and limiting each branch. The application combines those rankings. Model work runs outside the admission transaction.

The session identifies the reader. A trusted operator uses `Rights.change` for direct document grants and `Rights.group` for a group's documents. `Rights.policy` replaces **all** memberships, explicit denials and the reader's access interval together. Omitted restrictions are cleared. Direct and group grants combine. Denial and retirement win. An optional interval includes its start and excludes its end, in seconds since the Unix epoch.

Access changes and expiry apply to the next independent request, including another search, a retry or opening a previously returned anchor. Sessions expire after 15 idle minutes or eight hours from issue. Neither deadline truncates an admitted request. Pauses and model calls keep its decision. Cancellation, route restrictions and physical PDF integrity still apply. An open fails if the original bytes no longer match the selected revision.

An independent import or rebuild records the catalog generation and file metadata before asking its operator guard once, including every restart. Only admitted work reads the file. Replacement, revision changes or a catalog update during admission stop processing. Use a protected local directory with stable file identities. Metadata alone cannot prove the history of files under hostile control.

A model wait inside that job continues the same work. Publication requires a matching file identity, digest and expected generation. Reading the result requires a new request. For a job that has yet to start, the SQL governor evaluates the shared admission check after both local and database capacity become available.

## Local update packages

`FilePackageCache` is an adapter for a single installation-wide `UpdateCoordinator`. Start with an empty private directory on a local filesystem with stable file identities. On Windows, restrict the directory ACL to the maintenance account. Use the same coordinator journal for updates, recovery and pruning, and give every consumer of the cache the same usage authority. Keep cache files and their ownership database under the maintenance account's exclusive control.

Import an approved `WheelBundle` with `cache.store(bundle)`. The cache verifies the manifest identity and copies the manifest and its declared wheels into private storage. `select_bundle(cache, artifact)` checks the current artifact permission and the local bundle without contacting a source. To replenish a missing package, pass `download_from` and configure an upstream that authorizes that exact source and artifact. A changed local bundle stops selection. Use `cache.borrow(artifact)` for a synchronous installer operation that must hold the cache lock while it reads the selected files. The stopped-probe backend uses this lock during the installer's switch.

Call `coordinator.prune_packages(cache, approval, now=...)` for cleanup. The coordinator protects unfinished plans. The cache's `pinned_usage(approval)` callback must reauthorize every candidate and hold all installation and shared-consumer usage, marks and effective retention policies stable through that candidate's removal. The default retains the two most recent predecessors without an age limit. An installed package, a marked package, a package with a pending return, or any package with uncertain use stays protected. A protection reason from any consumer retains the shared bundle.

An interrupted removal leaves a durable record. Run cleanup again with current approval and usage evidence. Affected packages stay unavailable for selection pending reconciliation. A changed path, unexpected file, or unregistered directory stays outside automatic removal. If an import stops before ownership is committed, inspect any unregistered staging directory within the dedicated cache before removing it. An explicitly approved import can replenish a package after cleanup completes.

The regression uses synthetic wheel bundles and stopped loopback probes. Run it on Windows and Ubuntu with `python -B -m unittest discover -s tests -p test_update_plan_cache.py`. The live maintenance backend still requires an independent deployment adapter and live recovery evidence.

## Recovery controls

Use one dedicated rights authority per pilot collection. Catalog exports alone cannot restore access. The independent recovery record includes direct grants, groups, memberships, denials, validity intervals and retirements. Document identifiers retired with `Catalog.remove` cannot be reused. Removal revokes access first. If interrupted, reconcile the catalog and retry the removal before confirming a new checkpoint.

1. Export a complete catalog with `catalog.export(folder, key)`. While the source is available, call `catalog.confirm(folder, key, separate_folder, control_key)` with an independent key. It checks the published source state and saves current permissions and retired identifiers separately. Unpublished page progress must be reconciled separately.
2. Keep the latest returned receipt in trusted operator custody outside both backups. Invalidate the previous receipt on any change to permissions, retirements or published data. Confirm again after changes and export again if the catalog changed. Keep keys separate from the backups. If freshness is uncertain, keep recovery closed. The pilot cannot detect a rollback of the independent operator record together with every store.
3. Construct `RecoveryControl(separate_folder, control_key, latest_receipt)`. Use the live rights store or call `rights.recover(control)` on an empty replacement. This restores no sessions. Call `catalog.restore(folder, key, control=control)` against a fresh catalog with matching originals. Only open clients after checking current permissions and reconciling outstanding work.

The old numeric watermark, legacy grant stores and schema-1 exports do not establish provenance. Reconcile legacy permissions independently and create fresh exports before switching. The pilot has no automated migration.

This is not a production deployment. It does not provide production identity provisioning, a persistent key vault, multi-host failover, arbitrary untrusted-document isolation or a general archive. Model availability and source changes must be reconciled by the operator. Test results apply only to the exercised profiles and fixtures.
