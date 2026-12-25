# CRAFT development plan

## Current state

- The [synthetic PDF pilot](PILOT.md) exercises document extraction, exact and meaning-based search, page references and access checks through the browser portal and MCP. The guide records a full Linux exercise and a supplementary Windows browser exercise, with their different scopes. Start with the [README example](../README.md#start-with-one-question).
- The [progressive search pilot](PROGRESSIVE_SEARCH.md) offers a Python caller an early exact page and one optional background search. Any additional candidate is retrieved under a fresh authorization decision.
- The [installer](INSTALL.md) consumes approved wheels and provides local supervision, update and recovery procedures. Separate guides cover [scoped removal](UNINSTALL.md) and [optional dedicated container services](CONTAINER_SERVICES.md). These workflows are available for qualified test setups. The public demonstration uses generated data.
- The [local setup starter](INSTALL.md#install-a-local-verification-copy-from-the-desktop) can install an approved synthetic probe in a fresh per-user directory after graphical confirmation. It checks the loopback portal and leaves the verified installation stopped.
- The [coordinated update plan](UPDATE_PLAN.md#switch-an-installed-bundle) supports an explicitly designated, already running installer supervisor on one application host. Qualification against a live SQL target is pending.
- Search reads retain a [consistent set of authorized revisions](SEARCH.md). The optional [knowledge adapter](KNOWLEDGE.md) connects a separately prepared module. Search and source opening remain usable with the base application alone.
- The [offline installer](INSTALL.md#include-archive-in-an-offline-installation) can include an approved Archive wheel. The [internal Archive call](PILOT.md#register-a-confirmed-batch-document-locally) registers a confirmed synthetic placement with source retention. Portal integration is pending.
- [File publication restart tests](FILE_TARGETS.md#qualify-a-destination) passed on Windows with local storage and native SMB, and on Ubuntu under WSL with local ext4 storage. The tests cover abrupt client exits, replay in a fresh process, idempotent activation, and rejection of conflicting or damaged files. These tests use a local SQLite catalog. A separate Windows SMB check with SQL Server confirmed idempotent restart after abrupt client exits before and after the catalog commit. Local TCP source-process checks on Windows and Ubuntu under WSL rejected interrupted or damaged input, preserved the previous active version, and activated the replacement once after retry.

## Planned verification

| Area | Work to verify | Dependencies |
| --- | --- | --- |
| Search and recovery | Record comparable full Windows and Linux runs covering access changes, page references, denied browser and MCP actions, and recovery on a fresh target. | Matching CRAFT and CRAFT Shared revisions, synthetic documents, isolated SQL and compatible local model and OCR tools. |
| Installation lifecycle | Qualify installation, supervised startup, update, rollback and scoped removal for the selected package and service combinations on each target. Verify that shared services and data survive removal. | Approved wheel sets, disposable environments and compatible optional service versions. See the [installer verification guide](INSTALL.md#verify-the-target). |
| Distributed model work | Verify that search can acquire capacity at a safe boundary and that a waiting ingestion job resumes once. Exercise cancellation and confirm capacity release. Qualify explicit resource-host routing and adaptive capacity against SQL before deployment. | A compatible [CRAFT Shared](https://github.com/gecompat/CRAFT_Shared) revision, disposable SQL coordination and a qualified model runtime. See the [model pool guide](MODEL_POOL.md). |
| File-share qualification | Establish exclusive control of the Windows SMB output, including effective permissions on the share and its filesystem. Verify Linux SMB and NFS on the intended platforms. | Dedicated test shares, verified ownership and permissions, and supported client and server configurations. |
| File publication and recovery | Verify durability, replay and recovery after actual connection loss, storage service interruption and power loss. Verify backup and restore on a fresh target. | Isolated fault-test infrastructure, the production metadata store implementation, and independently confirmed recovery evidence. |

Windows and Linux are required targets. Future macOS support is planned in four stages covering browser access, a native desktop client, full local installation with optional modules, and server operation with background services. The [contributor instructions](../AGENTS.md#platform-requirements) apply those stages to architecture reviews today. macOS implementation and verification are pending.

Use issues for actionable changes and pull requests for test results. This plan records intended work and pending evidence. Implementation, deployment and acceptance require their own decisions and evidence.
