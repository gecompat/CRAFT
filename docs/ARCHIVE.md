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

Use synthetic PDFs in this local pilot. Browser delivery and catalog
registration require separate integration.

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
