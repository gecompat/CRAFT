# Working on CRAFT

This repository owns the search application, source references, permission checks, browser portal and MCP tools. Keep the application usable without optional knowledge or archive modules.

## Documentation

- Write public documentation in English. German user and installation guides may follow separately. Keep translations consistent with the English instructions.
- Keep the [README](README.md) focused on the intended reader, what works today and a first useful step with an observable result. Distinguish proposals from working features. Keep setup in [the pilot guide](docs/PILOT.md) and recovery behavior in [the technical guide](docs/RECOVERY.md).
- Put actionable work in issues, change rationale and verification in pull requests, and durable checks with the feature. Keep approval records, internal plans and run logs out of the README. Use only material cleared for public release.
- Keep the [public plan](docs/PLAN.md) current with supported workflows, planned work, dependencies and pending verification.
- Verify every changed link and example. When behavior changes, update the affected instructions in the same change.

## Technical work

- Bind effective access and exact source revisions together in storage once per independent request. Filter every search branch before ranking and limits. Keep that decision through model calls, pauses and output, without holding a database transaction during inference. A denied document must leave no visible evidence.
- Obtain fresh decisions for follow-ups, opening an anchor, retries, restarts and independent jobs when they start. Test grants, withdrawals, memberships and expiry during active requests and on the next request in the same session. Preserve cancellation, source integrity, delivery restrictions and generation checks.
- Explain the failed operation, its impact and a safe next step. For authorized diagnosis, associate a safe category, component, verified cause or unknown cause, and the user message with an opaque reference where disclosure is safe. Keep missing and denied resources indistinguishable and exclude credentials, user data, private paths and raw exceptions. Test negative cases and failure of diagnosis.
- Preserve source revision, page and anchor. Compare vectors only within compatible profiles. Respect configured processing boundaries. Never silently send data to another provider.
- Keep original files separate from the catalog. Require current independent recovery evidence and deny stale rights or retired identifiers. Test changes with fresh stores and verify rejected imports leave the target empty.
- Keep reusable processing in [CRAFT Shared](https://github.com/gecompat/CRAFT_Shared).

## Platform requirements

Windows and Linux are equally required targets.

- Avoid unnecessary operating system dependencies. Isolate platform-specific functions behind portable interfaces. Review the design for four successive macOS stages. First support browser access to an existing installation, then a native desktop client for an existing installation, then a full local installation including optional modules, and finally server operation with background services. Keep browser and desktop access on common application interfaces. Defer macOS implementation and testing until separately approved.
- Define acceptance criteria for both targets and run the relevant tests on each. For affected features, verify source paths and page references, access denial through the browser portal and MCP, database connectivity and recovery on a fresh target.
- Record the checks and results separately for each target in the pull request. Explain any deviation, its impact and the follow-up needed. Mark skipped or blocked checks explicitly. A pass on one target does not establish a pass on the other.

## Starting work and using Git

- Confirm the task, permitted changes and publication scope. Verify the target GitHub repository ID and visibility, current branch, worktree and index, and compare the local base with the directly queried remote default branch. Preserve existing changes and use a separate worktree when another task occupies the checkout.
- For authorized public changes, start from the verified remote base on a `codex/` task branch. Review the staged diff and public metadata before committing. Use the confirmed GitHub noreply identity for both author and committer fields. Push the task branch normally, open a draft pull request, and obtain review and required checks before merging. Respect branch protection. After pushing, verify the remote branch tip directly. After merging, verify the result on remote `main` and recheck the worktree and index.

## Before submitting

Run the [local checks](docs/PILOT.md#install-the-two-packages) for code changes. Exercise affected clients and recovery paths in an isolated pilot when relevant. Record what ran and what could not be verified. Use synthetic examples only. Keep credentials, private paths, real documents and local settings out of commits, logs and examples.

- Before testing, assign a unique run ID, record the starting inventory, and associate new resources with that run. Remove disposable resources owned by the run after success, failure or interruption. Compare the final inventory with the baseline and record any unresolved residue. After integration, remove only your own unneeded worktrees and merged task branches with the appropriate permission. Preserve shared resources and other contributors' work.
- Record implementation and integration status, actual checks, cleanup and formal acceptance separately. Report the result to the coordinator through the approved channel when authorized. Identify any pending checks, acceptance or delivery.
