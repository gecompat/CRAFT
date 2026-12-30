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

## Routing and context

The proposed design places two responsibilities in the CRAFT base application. A **capability router** would select skills, tools and agents for a request. A **context broker** would determine which approved information the selected integration may receive. The proposal covers bounded requests. It does not introduce an autonomous agent platform.

### Selecting a capability

Each integration would register a versioned description of its capabilities, inputs, outputs, security requirements and dependencies. Discovery would first filter entries by current access and integration policy. An exact identifier would select the requested compatible version. For a request in natural language, semantic search could rank the permitted descriptions. If a requested version is unavailable, the caller should see that limitation before choosing an alternative.

Discovery would reveal a short description first. CRAFT would load protected instructions and detailed tool definitions only when needed and permitted. A composite capability could delegate individual steps within the original request's limits on total cost, latency and delegation depth. Each step would need its own access check and share the remaining budget. The workflow would specify whether each capability is required, recommended or optional.

| Dependency | If it is unavailable |
| --- | --- |
| Required | Stop the dependent action and explain what is missing. |
| Recommended | Offer a permitted alternative and describe the loss of coverage. |
| Optional | Omit the step and continue with the available results. |

For example, without Knowledgebase, CRAFT could still search permitted documents and open citations. A request that specifically requires a reviewed lesson would report that the lesson cannot be checked.

### Continuing work across AI applications

A handoff could carry the task, completed steps, open questions and references to evidence. The source owner would decide which context may be shared for that purpose and audience. The broker would apply the security level of the material and the receiving integration's processing limits before release. The receiving application would need current access to reopen each reference. A handoff would transfer neither a session nor permission to act.

Mail is a proposed additional search source. A reader might find an approved message in one application and continue reviewing its evidence in another. Sending a reply would require a valid approval covering that action, its content and recipients. CRAFT could reuse an existing approval within its scope and validity. Otherwise the action would wait for approval.

Open interfaces and a possible SDK for discovery, handoff and invocation are design options. The supported pilot interfaces remain the browser portal and MCP.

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
