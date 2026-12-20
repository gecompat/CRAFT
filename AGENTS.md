# Working on CRAFT

This repository owns the search application, source references, permission checks, browser portal and MCP tools. Keep the application usable without optional knowledge or archive modules.

## Documentation

- Write public documentation in English. German user and installation guides may follow separately. Keep translations consistent with the English instructions.
- Keep the [README](README.md) focused on the intended reader, what works today and a first useful step with an observable result. Distinguish proposals from working features. Keep setup in [the pilot guide](docs/PILOT.md) and recovery behavior in [the technical guide](docs/RECOVERY.md).
- Put actionable work in issues, change rationale and verification in pull requests, and durable checks with the feature. Keep approval records, internal plans and run logs out of the README. Use only material cleared for public release.
- Verify every changed link and example. When behavior changes, update the affected instructions in the same change.

## Technical work

- Bind effective access and exact source revisions together in storage once per independent request. Filter every search branch before ranking and limits. Keep that decision through model calls, pauses and output, without holding a database transaction during inference. A denied document must leave no visible evidence.
- Obtain fresh decisions for follow-ups, opening an anchor, retries, restarts and independent jobs when they start. Test grants, withdrawals, memberships and expiry during active requests and on the next request in the same session. Preserve cancellation, source integrity, delivery restrictions and generation checks.
- Preserve source revision, page and anchor. Compare vectors only within compatible profiles. Respect configured processing boundaries. Never silently send data to another provider.
- Keep original files separate from the catalog. Require current independent recovery evidence and deny stale rights or retired identifiers. Test changes with fresh stores and verify rejected imports leave the target empty.
- Keep reusable processing in [CRAFT Shared](https://github.com/gecompat/CRAFT_Shared).

## Platform requirements

Windows and Linux are equally required targets.

- Avoid unnecessary operating system dependencies. Isolate platform-specific functions behind portable interfaces. Design these interfaces for future macOS support. Full macOS implementation and testing are not yet required.
- Define acceptance criteria for both targets and run the relevant tests on each. For affected features, verify source paths and page references, access denial through the browser portal and MCP, database connectivity and recovery on a fresh target.
- Record the checks and results separately for each target in the pull request. Explain any deviation, its impact and the follow-up needed. Mark skipped or blocked checks explicitly. A pass on one target does not establish a pass on the other.

## Before submitting

Run the [local checks](docs/PILOT.md#install-the-two-packages) for code changes. Exercise affected clients and recovery paths in an isolated pilot when relevant. Record what ran and what could not be verified. Use synthetic examples only. Keep credentials, private paths, real documents and local settings out of commits, logs and examples.

Review the staged diff and respect branch protections. Remove your disposable test data, environments and services after use, including on failure. After integration, remove only your own unneeded worktrees and merged task branches with the appropriate permission. Preserve shared resources and other contributors' work.
