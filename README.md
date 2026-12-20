# CRAFT

Search local PDF documents with page-level evidence and permission checks. The first milestone is an isolated, synthetic pilot.

Licensed under the Apache License, Version 2.0. No third-party model weights are distributed here.

## Scope

The application indexes a mixed digital and scanned PDF alongside a second document with a similar but different statement. Two local identities use a loopback browser portal and a stdio MCP server. The pilot checks page references, access changes, model profile switching, interrupted work and recovery from an authenticated export. It is intended for isolated, synthetic data only.

## Build and test

Use Python 3.10+ in an empty virtual environment. Check out the matching [shared library](https://github.com/gecompat/CRAFT_Shared) alongside this project. From the project root, install both local packages in one operation. Do not fetch an unrelated package with a similar name.

```text
python -m pip install ../CRAFT_Shared .
python -m pip check
python -B -m unittest discover -s tests
```

For the optional browser check, include the browser extra by replacing the final dot on the install line with `".[browser]"` and have Microsoft Edge installed. Unit tests use synthetic data and local loopback connections. The complete exercise requires the prerequisites below.

## Reproduce the pilot

1. Use a disposable SQL Server 2025 Standard Developer instance. Create three **empty, dedicated** databases for the catalog, live permissions and recovery. Use an isolated test login limited to these databases. Setup uses CREATE TABLE, ALTER on the test schema, SELECT, INSERT, UPDATE and session/transaction application locks. Never point this exercise at an existing collection. Run the server locally or through a protected tunnel.
2. Provide Tesseract 5 and German trained data on the process path. The synthetic scan renderer uses DejaVu Sans on Ubuntu or Arial on Windows. The primary exercise targets Ubuntu 22.04 x64. The supplementary test uses Windows 11 x64. CPU inference needs no external model service.
3. Supply the following two files from the [pinned model revision](https://huggingface.co/intfloat/multilingual-e5-small/tree/fd1525a9fd15316a2d503bf26ab031a61d056e98) after checking applicable terms. Place both directly in one local model directory. The loader verifies SHA-256 before use.

| Source | Local file | SHA-256 |
| --- | --- | --- |
| onnx/model.onnx | model.onnx | `ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665` |
| tokenizer.json | tokenizer.json | `0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39` |

4. Supply process-local settings through a trusted launcher. Use `CRAFT_HOST`, `CRAFT_PORT`, `CRAFT_USER`, `CRAFT_PASSWORD`, `CRAFT_DB`, `CRAFT_AUTH_DB`, `CRAFT_RECOVERY` and `CRAFT_MODEL`. Keep credentials out of arguments, logs and source control. The three database names must be distinct. The runner creates temporary synthetic PDFs, short-lived sessions and a separate snapshot key. It never needs a real account or original document.
5. Run `python -B -m craft_app.pilot`. Use a separate set of empty databases and `python -B -m craft_app.pilot --windows` for the supplementary browser run. A successful process prints a JSON summary. Review counts and errors before acceptance. The runner removes its temporary files. **The operator must dispose of the isolated SQL resources and test login after verification**, including failed attempts. Do not reset a shared database.

## How to interpret results

The exact path checks ordered lines. The semantic path embeds a question separately per available profile. Rank fusion uses a constant of 60. Ties across partitions are reranked from permitted text in one temporary vector space. Stored incompatible vectors are never compared. Reranking consumes additional inference but does not rebuild the stored document index. The test transformation reverses coordinates. It does not qualify different model families.

The HTTP and MCP adapters share authorization logic. The operator supplies `CRAFT_SOURCE` and a short-lived `CRAFT_TOKEN` to an individual session. The pilot starts both adapters automatically. The portal uses a random loopback port and the MCP reference client uses protocol 2025-11-25. Clients cannot select another user in a query.

The bounded SQL implementation uses one optimistic JSON state per store, with a 20 MiB metadata limit. It ranks authorized candidates in memory. The operator backs up original PDFs separately.

## Recovery controls

Use one dedicated rights authority per pilot collection. Document identifiers retired with `Catalog.remove` cannot be reused. Removal revokes access first. If interrupted, reconcile the catalog and retry the removal before confirming a new checkpoint.

1. Export a complete catalog with `catalog.export(folder, key)`. While the source is available, call `catalog.confirm(folder, key, separate_folder, control_key)` with an independent key. It checks the published source state and saves current permissions and retired identifiers separately. Unpublished page progress must be reconciled separately.
2. Keep the latest returned receipt in trusted operator custody outside both backups. Invalidate the previous receipt on any change to permissions, retirements or published data. Confirm again after changes and export again if the catalog changed. Keep keys separate from the backups. If freshness is uncertain, keep recovery closed. The pilot cannot detect a rollback of the independent operator record together with every store.
3. Construct `RecoveryControl(separate_folder, control_key, latest_receipt)`. Use the live rights store or call `rights.recover(control)` on an empty replacement. This restores no sessions. Call `catalog.restore(folder, key, control=control)` against a fresh catalog with matching originals. Only open clients after checking current permissions and reconciling outstanding work.

The old numeric watermark, legacy grant stores and schema-1 exports do not establish provenance. Reconcile legacy permissions independently and create fresh exports before switching. The pilot has no automated migration.

This is not a production deployment. It does not provide production identity provisioning, a persistent key vault, multi-host failover, arbitrary untrusted-document isolation or a general archive. Model availability and source changes must be reconciled by the operator. Test results apply only to the exercised profiles and fixtures.
