# Local Archive review adapter

The adapter connects a local, reviewed scan batch to CRAFT permissions.
It is a Python integration point for a trusted application process. The
base PDF service keeps its existing behavior when Archive is absent.

## Bind a local pilot

1. Use the approved CRAFT and Shared packages and the optional Archive package.
   The contract has been checked with [Archive 0c04d1b](https://github.com/gecompat/CRAFT_Archive/tree/0c04d1bcd821b3acbcefef4b320055f5b4ff5bae)
   and [Shared c0cba3c](https://github.com/gecompat/CRAFT_Shared/tree/c0cba3ccae10b7185c381562b4db54f1b65f9e87).
   The integration candidate also passes with
   [Archive 0.1.0.dev2](https://github.com/gecompat/CRAFT_Archive/tree/1c25985df59bd8e0938c05362dda560e1d50895e),
   which is the version to use with the candidate. Requalify before updating
   either dependency.
2. Keep the synthetic inputs in a dedicated local directory controlled by the
   operator. Independently confirm the CRAFT authority issuer.
   `open_archive(authority_store, issuer, source_directory)` returns
   `None` if the optional package is absent.
3. In trusted setup code, call `bind(assignment, fronts, backs)` with an
   Archive `Assignment` and scanner page metadata for the exact confirmed
   file revision. Call `assign(handle, letters, **review)` to apply the
   complete reviewed partition. Both methods return opaque labels for the
   operator to assign through the existing CRAFT rights authority.
   Logical grants are distinct for preview, search and OCR, and for each
   letter and partition revision. Whole-file inspection and filing use
   separate labels, even if a reader can see every letter.

The trusted application keeps the assignment, source path and physical page
origins server-side. A request addresses a bound batch and logical letter and
receives only allowed logical page information. Pass the session token and a
fresh Shared `RequestScope` to each independent request. The adapter resolves
the identity, issuer, current grants, memberships and expiry from CRAFT.
Ordinary rights changes apply to the next independent request.

For physical sheet review, trusted setup code can pass Archive's
`SheetEvidence` as `bind(..., sheet_evidence=evidence)` when the installed
Archive package supports it. Verify scan order, separator and scanner
metadata in the producer before constructing that object. The ordinary bind
call works with older Archive packages. An unsupported opt-in rejects the
new binding.

`review_sheets(token, handle, scope)` gives trusted local producer or operator
code the Archive assessment for the current handle and verified source
revision. It requires the handle's current whole-file inspection label.
Without opt-in the result is `None`. In an assessment an uncertain count is
`None`, and an issue carries a position only where the evidence supports it.
Use the assessment to prepare clarification. Resolving issues and presenting
the result to a reader require separate integration.

## Read, process and check delivery

`read(..., "preview", scope)` returns PNG bytes for the selected logical
pages. `read(..., "search", scope, query=...)` returns matching native text
from that letter. No original PDF bytes, sibling information or whole-source
digest accompanies a logical result. `before_send` lets the caller register
a final integrity check. Keep the scope open and use the registered check at
the delivery boundary. Source replacement, a new partition and cancellation
block delivery.

`begin_ocr` prepares only the permitted page images for a trusted local
worker. The worker keeps the images and recognized text in memory.
`finish_ocr` uses a fresh request, rechecks the actor, grant, authority
revision and source, and consumes the job once. A changed authority revision
requires a new job, even if the original grant has since been restored.
Use `cancel_ocr` when discarding a job. The adapter neither invokes an OCR
provider nor publishes observations to the PDF catalog.

`review_filing` checks both whole-file labels and verifies the current
assignment with Archive Intake. It returns the confirmed source revision
to the separately authorized caller. A future filing operation still needs
its own authorization and integrity check. This adapter does not copy,
move or remove source files.

## Acknowledge one watched raw input

This internal call uses an Archive wheel that provides `WatchedIntake`. It
keeps the normal review and filing paths compatible with earlier wheels.
Trusted setup calls `service.bind_watched(assignment)` with an inspect-only
`Assignment`, `mode="watched"`, an
opaque 32-hex key, a local source and an independently confirmed SHA-256
revision and rule version. This binding requires no page metadata. Assign
its returned inspect label through the existing CRAFT rights authority. Keep the
[private watched journal](https://github.com/gecompat/CRAFT_Archive/blob/5a7456a196e906b5bf9a6a67400ed55a17487525/docs/PILOT.md#acknowledge-a-watched-input-after-restart)
and its trusted binding across restarts.

When the approved delivery is complete, the trusted producer supplies
`WatchedCompletion(assignment, owner, source_stamp)` with the exact
assignment, actor and file stamp. Get the SHA-256 and stamp from the same
verified file read. The producer's `pin_completion(reference)` context
must keep the completed original current. It yields a point lookup
callable returning the completion or `None`. This callback runs under the
existing Authority pin and must avoid acquiring it again. Incomplete
delivery, ordinary file events and an unchanged file size are insufficient
to supply a completion. Resolve the file and rule server-side.

With a fresh Shared `RequestScope`, call
`service.acknowledge_watched(token, reference, scope, journal=journal, pin_completion=pin_completion)`.
On restart restore the same approved assignment and current inspect right
via the existing binding workflow. Replay the same assignment reference
with `reconcile=True`. A previously recorded acknowledgement returns the
same opaque receipt reference with `new=False`. A missed first event may
create the receipt once if the completion and authorization are current.
The result includes only the acknowledgement reference and whether it is
new. Filing requires its own separate workflow. This entry point adds no
scanner, upload endpoint, directory listing or automatic placement.

### Keep the producer's completion original

For one already protected raw input, trusted local code can use
`WatchedProducer(service, assignment, owner, area)` from
`craft_app.archive_watched_producer`. Provision a separate private completion
directory with a regular `completion.lock` file, then call
`WatchedCompletionArea.bind(directory)` and retain that trusted binding.
The source and completion areas must both be private to the service owner.
On Windows use private ACLs. On Linux use owner-only files and directories.
All cooperating producers for the same completion use the same area and lock.

After the trusted delivery has explicitly ended, call
`producer.finish(token, scope, revision=sha256, source_stamp=stamp)` with its
independently confirmed digest and file stamp. The producer verifies the
current assignment, actor, inspection right and exact unchanged bytes.
A retry of the same completed original reports `False` and leaves the file
and completion record intact. Pass `producer.pin_completion` as the trusted
lookup to `acknowledge_watched`. The point lookup reopens durable state after
restart. Only the CRAFT consumer may use it for an authorized acknowledgement.

The producer neither creates, restores nor extends a grant. The source
remains in place. The calling application supplies the actual delivery
completion signal.

### Reopen an approved inspect binding

For an explicitly enrolled reference, trusted setup calls
`producer.seal_binding(token, scope)` after the current assignment and its
direct inspect label are already authorized in the configured CRAFT
Authority store. The producer saves one separate private original. Keep its
returned SHA-256 and file stamp as independent trusted approval. The
completion record alone cannot be used as approval.

When first-time setup and grant confirmation run in separate processes, a
trusted installer can call
`producer.seal_prepared_binding(token, scope, prepared, added)`.
`WatchedPreGrantOriginal` and `WatchedInspectAddOriginal` each supply an
independently approved SHA-256 and exact file stamp. They attest the fixed
private files `pre-grant.json` and `inspect-add.json` in the bound
completion directory. Both use canonical compact JSON with sorted keys
and a final newline.

The schema-1 pre-grant record uses purpose `watched-inspect-pre-grant`.
Its `seal` is the proposed ordinary inspect binding for the exact source
and label originally issued by CRAFT. It also names the completion directory
and lock identities as `area` and `lock`, the separately approved
grant-binding digest as `grant`, and the permitted `issued_at` and
`valid_until` times. The independent Add receipt must confirm that grant
binding and the same store, owner and label. The owner must have a current
session and the same effective direct right when the seal is written.

This call produces only the private seal, with no replacement of an existing
file. An exact interrupted publication can be confirmed under the same
approvals. Conflicting or incomplete metadata requires operator review.
Approve the resulting seal independently before calling `restore_binding`.

After a restart, reopen the same configured Authority, provisioned area
and assignment. With a fresh user session and scope, call
`producer.restore_binding(token, scope, approved)`. It opens the approved
original under the producer lock and checks the exact store, owner, rule,
source revision and original file identity. The same direct inspect label
must still be effective. This step restores only the process-local
assignment binding. Later requests recheck the protected original and the
current direct right. Missing approvals, changed originals and withdrawn
rights require separate operator review. There is no session export or
automatic setup on a read request.

## File one confirmed PDF

Trusted application code can use `craft_app.archive_filing.SingleFileFiling`
with a `FilingAssignment` for one previously validated PDF revision. It
supplies the owner, source revision, rule version, destination folder and
suggested filename. Validate untrusted input through the application's PDF
processing boundary before creating the assignment. The service verifies
the bound revision and file identity without parsing the PDF.

Grant the assignment's read and write labels separately through CRAFT. The
read label permits a filename preview. Confirmation and recovery require
both current grants. Pass an assignment pin that protects the approved rule
and producer generation and serializes destination writers across cooperating
processes. Acquisition precedes the CRAFT Authority pin. Use a separate
private Archive transfer journal and an initialized private `OperationStore`.
All cooperating filings in the same destination area share both stores.
The operation store binds each physical transfer to its first confirmation
across restarts, including an interruption before the final name is published.

Call `preview(token, scope)` for the suggested name. To edit it, call `preview`
again with `filename` set to the new PDF basename. Call
`confirm(token, operation, scope)` with the latest reviewed operation ID.
Names conflict regardless of letter case. A successful receipt confirms the
new copy and source retention. If confirmation ends without a receipt, call
`resume(token, operation, filename, scope)` with the same operation ID and
reviewed name. It checks the original operation binding and transfer journal
with fresh authorization. Ask the operator to reconcile an unavailable result
before submitting a new filing.

A trusted caller can open
`with filing.confirmed_placement(token, operation, filename, scope) as (result, recheck):`
to verify an already completed copy with the same operation and reviewed name.
This needs an Archive package that provides `Intake.confirmed_archive`. It
requires the existing private operation binding and completed transfer
journal. The result carries the exact transfer ID and Archive placement for
use inside the trusted process. The assignment, current CRAFT rights and
transfer remain pinned inside the context. Call `recheck()` immediately before
the dependent commit, using the same scope and without acquiring the same
authority again. A missing, interrupted or replaced copy is unavailable.
This check creates neither a copy nor a catalog record.

Use synthetic PDFs in this local pilot. Browser delivery requires separate
integration.

### Register one filed PDF in the Archive catalog

After confirming the copy, trusted application code can call
`filing.register_placement(token, scope, binding=binding, approval=approval,
check_approval=check_approval)`. Use an existing initialized catalog with
`Catalog.register_confirmed_archive` and an owner-bound
`CatalogPreviewBinding` for the same transfer journal. Supply a
`FilingCatalogApproval` from `craft_app.archive_filing_catalog` that binds the
assignment, original operation and reviewed name to independently verified
source provenance and classification. Provenance includes the source ID,
whole-file revision and complete one-based page sequence. The service derives
the stable occurrence key. The browser does not supply these records or
receive the internal entry and path.

The application must verify that `check_approval(approval)` still matches the
independently approved original under the held assignment lease. This check
must neither reacquire a held lease nor enter the Authority or catalog again
or write state. Use distinct locks for the catalog area and the producer or
assignment. The service acquires the catalog area lock before the assignment
lease, CRAFT Authority and existing transfer lock. Both setup paths must
preserve that order across cooperating processes.

Use the ordinary Authority writer to grant the exact
`approval.register_grant(binding)` directly and separately from the filing
rights. When registration returns without confirmation, repeat the same
request with `confirm_only=True`. This opens the clean catalog read-only and
also requires the current direct `binding.occurrence_grant(occurrence)` for the
exact registered occurrence. Setup derives this label from the independently
verified catalog occurrence. A readback cannot create a missing row. The
service records placement metadata and page provenance. It does not publish
document text to the search index.

### File under one independently approved rule

Trusted setup may pass a `FilingCatalogPolicy` to
`SingleFileFiling(..., policy=policy, check_policy=check_policy, read_proof=read_proof)`.
The separately approved policy binds the Authority and owner, catalog area,
assigned profile, saved rule revision, identities of both folders, PDF
condition, classification and validity window. Use the ordinary Authority
writer to assign the two direct labels from `policy.filing_grants()` once
for this scope. The first permits reviewing a PDF. Copy and reconciliation
require both. An existing caller using the per-file assignment grants can
continue with the constructor without a policy.

Use the existing shared assignment hold to obtain the exact current
`FilingAssignment` for each PDF. `check_policy(policy)` verifies the
live approved original. `read_proof(assignment)` returns a
`ScopedFilingProof` with that policy's approval digest, the exact assignment,
the live saved `FilingRuleBinding`, the verified single-file source stamp,
and the digest of the independently verified whole-PDF proof. The provider
validates the original proof bytes for the PDF revision and binds them to
that policy and file. Resolve the saved rule from current trusted state and
obtain the matching revision and stamp with Archive's `inspect_source`.
Both callbacks operate under the existing assignment and
Authority holds without acquiring either again or writing state.

CRAFT binds the proof to the review and the retained operation. Archive
checks the exact source revision, reviewed destination and transfer journal
through publication. Reconcile using the original proof, operation and
filename. To register a scoped filing, use the same policy with the separate
registration contract below.

### Register under one independently approved filing rule

A trusted server adapter can opt into `filing.register_scoped_placement(...)`
with a `FilingCatalogPolicy`. Confirm the policy original separately before
use. It binds the CRAFT Authority and owner, the catalog area identities, the
assigned profile and saved rule revision, both folder identities, the PDF
condition, and the operator's classification and validity window. Use
`FilingRuleBinding` for the stable rule revision. The individual filing's
producer reference does not identify that saved rule.

For each completed copy, supply a separate `FilingCatalogApproval` built by
trusted code from the original operation, reviewed filename and confirmed PDF
revision and pages. This supplies per-file evidence within the policy.
`check_policy(policy)` verifies the independently confirmed policy original.
`verify_approval(approval)` verifies the exact current per-file evidence and
returns the independently resolved current `FilingRuleBinding`. Run these
checks under the existing leases without acquiring them again or re-entering
the Authority. CRAFT checks them again at commit.

The Authority writer can grant `policy.register_grant()` once for the exact
rule. Existing filing rights remain required. Add `policy.receipt_grant()`
separately to allow a read-only confirmation of the account's own operation
under that policy. It requires the current register grant and returns only
the opaque operation and confirmation status. It confers no catalog
inventory, document or search access. Unknown or differently scoped
operations receive the same unavailable response.

This server contract has no default policy or browser endpoint and does not
issue grants. The per-filing registration and occurrence-read contract above
remains available to existing callers.

## Diagnose failures and restart

Reader-facing failures share a neutral message with a safe next action.
A random reference links the failure to an in-process diagnostic with the
operation, component, classified cause and sanitized message. Trusted
operator code can use `diagnostic(reference)` or supply a
`diagnostic_sink` at setup. Do not send the diagnostic record to the reader.
Unclassified failures are marked unknown. The most recent 64 records
remain available in the process if the optional sink fails.

The adapter keeps review bindings and pending OCR jobs in memory. Restart
with newly verified assignments and new grants. Previous handles and jobs
do not survive a restart, and new partitions do not inherit old labels.
Preserve the authority's existing independent recovery rules. The adapter
does not store PDF bytes, OCR text or source paths in CRAFT SQL. Its use is
limited to the local synthetic pilot until the deployment and client
boundaries are qualified.

No portal or MCP operation is registered by the adapter. A future browser
or desktop client can use the same application boundary without receiving
paths. A native macOS client, local installation and service operation
require separate platform qualification.

## Run the focused checks

Install the base packages as in [the pilot guide](PILOT.md#install-the-two-packages)
and install the approved local Archive package in the same disposable
environment. From this checkout run:

```text
python -B -m unittest discover -s tests -p test_archive_authority.py
python -B -m unittest discover -s tests -p test_archive_filing.py
```
