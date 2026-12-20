# Search and recovery in the PDF pilot

The [pilot](PILOT.md) uses a bounded catalog and a separate rights store. The catalog holds metadata up to 20 MiB in a single versioned JSON state. The operator keeps original PDFs separately. Model weights are supplied locally.

## How to interpret results

The exact path checks ordered lines. The semantic path embeds a question separately per available profile. Rank fusion uses a constant of 60. Ties across partitions are reranked from permitted text in one temporary vector space. Stored incompatible vectors are never compared. Reranking consumes additional inference but does not rebuild the stored document index. The test transformation reverses coordinates. It does not qualify different model families.

The HTTP and MCP adapters share authorization logic. The operator supplies `CRAFT_SOURCE` and a short-lived `CRAFT_TOKEN` to an individual session. The pilot starts both adapters automatically. The portal uses a random loopback port and the MCP reference client uses protocol 2025-11-25. Clients cannot select another user in a query.

The SQL implementation uses optimistic updates and ranks authorized candidates in memory. The catalog export alone cannot recreate permissions. Use a surviving current authority or independently confirmed recovery evidence as described below.

## Recovery controls

Use one dedicated rights authority per pilot collection. Document identifiers retired with `Catalog.remove` cannot be reused. Removal revokes access first. If interrupted, reconcile the catalog and retry the removal before confirming a new checkpoint.

1. Export a complete catalog with `catalog.export(folder, key)`. While the source is available, call `catalog.confirm(folder, key, separate_folder, control_key)` with an independent key. It checks the published source state and saves current permissions and retired identifiers separately. Unpublished page progress must be reconciled separately.
2. Keep the latest returned receipt in trusted operator custody outside both backups. Invalidate the previous receipt on any change to permissions, retirements or published data. Confirm again after changes and export again if the catalog changed. Keep keys separate from the backups. If freshness is uncertain, keep recovery closed. The pilot cannot detect a rollback of the independent operator record together with every store.
3. Construct `RecoveryControl(separate_folder, control_key, latest_receipt)`. Use the live rights store or call `rights.recover(control)` on an empty replacement. This restores no sessions. Call `catalog.restore(folder, key, control=control)` against a fresh catalog with matching originals. Only open clients after checking current permissions and reconciling outstanding work.

The old numeric watermark, legacy grant stores and schema-1 exports do not establish provenance. Reconcile legacy permissions independently and create fresh exports before switching. The pilot has no automated migration.

This is not a production deployment. It does not provide production identity provisioning, a persistent key vault, multi-host failover, arbitrary untrusted-document isolation or a general archive. Model availability and source changes must be reconciled by the operator. Test results apply only to the exercised profiles and fixtures.
