# CRAFT development plan

## Current state

- The [synthetic PDF pilot](PILOT.md) exercises document extraction, exact and meaning-based search, page references and access checks through the browser portal and MCP. The guide records a full Linux exercise and a supplementary Windows browser exercise, with their different scopes. Start with the [README example](../README.md#start-with-one-question).
- The [installer](INSTALL.md) consumes approved wheels and provides local supervision, update and recovery procedures. Separate guides cover [scoped removal](UNINSTALL.md) and [optional dedicated container services](CONTAINER_SERVICES.md). These workflows are available for qualified test setups. The public demonstration uses generated data.
- Search reads retain a [consistent set of authorized revisions](SEARCH.md). The optional [knowledge adapter](KNOWLEDGE.md) connects a separately prepared module. Search and source opening remain usable with the base application alone.

## Planned verification

| Area | Work to verify | Dependencies |
| --- | --- | --- |
| Search and recovery | Record comparable full Windows and Linux runs covering access changes, page references, denied browser and MCP actions, and recovery on a fresh target. | Matching CRAFT and CRAFT Shared revisions, synthetic documents, isolated SQL and compatible local model and OCR tools. |
| Installation lifecycle | Qualify installation, supervised startup, update, rollback and scoped removal for the selected package and service combinations on each target. Verify that shared services and data survive removal. | Approved wheel sets, disposable environments and compatible optional service versions. See the [installer verification guide](INSTALL.md#verify-the-target). |
| Distributed model work | Verify that search can acquire capacity at a safe boundary and that a waiting ingestion job resumes once. Exercise cancellation and confirm capacity release. | A compatible [CRAFT Shared](https://github.com/gecompat/CRAFT_Shared) revision, disposable SQL coordination and a qualified model runtime. See the [model pool guide](MODEL_POOL.md). |

Windows and Linux are required targets. Future macOS support is planned in four stages covering browser access, a native desktop client, full local installation with optional modules, and server operation with background services. The [contributor instructions](../AGENTS.md#platform-requirements) apply those stages to architecture reviews today. macOS implementation and verification are pending.

Use issues for actionable changes and pull requests for test results. This plan records intended work and pending evidence. Implementation, deployment and acceptance require their own decisions and evidence.
