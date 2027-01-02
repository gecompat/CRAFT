# Run the PDF pilot

This guided check generates the [two workshop documents](../README.md#start-with-one-question), indexes them and compares the results for two readers. The runner starts and closes its own clients. It does not leave a portal running. Work only in a disposable environment.

To install, supervise or update a portal from approved wheels on Windows or Linux, follow the [installer guide](INSTALL.md).

## Install the two packages

Use Python 3.10+ in an empty virtual environment. The commands assume the [shared library](https://github.com/gecompat/CRAFT_Shared) and this checkout are in sibling directories named `CRAFT_Shared` and `CRAFT`. Adjust the relative path if needed. The sample PDFs use DejaVu Sans or Arial. From the project root, install both local packages in one operation. Do not fetch an unrelated package with a similar name.

```text
python -m pip install ../CRAFT_Shared .
python -m pip check
python -B -m unittest discover -s tests
```

For the optional browser check, include the browser extra by replacing the final dot on the install line with `".[browser]"` and have Microsoft Edge installed. Unit tests use synthetic data and local loopback connections. The complete exercise requires the prerequisites below.

## Reproduce the pilot

1. Use a disposable SQL Server 2025 Standard Developer instance with Full-Text Search installed. Create three **empty, dedicated** databases on this instance for the catalog, live permissions and recovery. Use one isolated test login limited to these databases. Allow schema setup, full-text catalog and index creation, data reads and writes, and session and transaction application locks. See [SQL search](SEARCH.md) for requirements. Never point this exercise at an existing collection. Run the server locally or through a protected tunnel.
2. Provide Tesseract 5 and German trained data on the process path. The synthetic scan renderer uses DejaVu Sans on Ubuntu or Arial on Windows. The full exercise was tested on Linux and the supplementary browser path on Windows. Select an environment by its capabilities. The tested OS versions are examples. CPU inference needs no external model service.
3. Supply the following two files from the [pinned model revision](https://huggingface.co/intfloat/multilingual-e5-small/tree/fd1525a9fd15316a2d503bf26ab031a61d056e98) after checking applicable terms. Place both directly in one local model directory. The loader verifies SHA-256 before use.

| Source | Local file | SHA-256 |
| --- | --- | --- |
| onnx/model.onnx | model.onnx | `ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665` |
| tokenizer.json | tokenizer.json | `0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39` |

## Run the exercise

1. Supply process-local settings through a trusted launcher. Use `CRAFT_HOST`, `CRAFT_PORT`, `CRAFT_USER`, `CRAFT_PASSWORD`, `CRAFT_DB`, `CRAFT_AUTH_DB`, `CRAFT_RECOVERY` and `CRAFT_MODEL`. Keep credentials out of arguments, logs and source control. The three database names must be distinct. The runner creates temporary synthetic PDFs, short-lived sessions and separate keys for the snapshot and its recovery record. It never needs a real account or original document.
2. Run `python -B -m craft_app.pilot`. For a second, independent run, use fresh empty databases and `python -B -m craft_app.pilot --windows` for the supplementary browser run. A successful process prints a JSON summary. Review counts and errors before acceptance. The runner removes its temporary files. **The operator must dispose of the isolated SQL resources and test login after verification**, including failed attempts. Do not reset a shared database.

## Check the result and clean up

The complete run should exit successfully and print a JSON report. Check `clients` for the HTTP and MCP results, including the denied search and denied direct open. The full exercise also checks `replay` after recovery. The optional Windows run adds browser checks and stops after the permission checks. It does not run the full load and recovery exercise.

Check that `request_scope` and `live_channels` both report `passed`. When a grant changes during a search, that search finishes with its original documents. The next search or page open uses current permissions in the same session. Check both removal and restoration of access.

After the run, remove the disposable environment, temporary package builds and any model copies created only for this check. Retain the report only if needed and safe to share. See [search and recovery](RECOVERY.md) for the limits of the result.

### Conditional search for trusted callers

`Catalog.search(..., touch_activity=False, required_source=SearchSource(document, revision, issuer, authority_revision))` lets an application require a previously selected source before using a query derived from it. CRAFT checks the source, authority issuer and authority revision inside the same authorized read context used to rank results. The source must have a readable indexed page at that revision. Results can still include other documents in the authorized catalog. Missing, stale and unreadable sources produce the same denial. Record user activity through the caller's confirmed-activity path after success.

The trusted application obtains the binding from an earlier authorized request. It must separately bind the selection to the user's session and input, obtain any required confirmation and handle expiration or replay. This argument is for in-process callers. The existing browser and MCP search inputs do not accept it.

## Start the configured portal

The configured portal and MCP session accept `CRAFT_MODEL_POOL=distributed` for one model pool shared through the verified authority database. Follow the [model pool setup and cutover](MODEL_POOL.md) before selecting it. The PDF pilot uses the default legacy pool in its disposable database.

The original `python -m craft_app portal` selects a temporary IPv4 loopback port. To choose a fixed address and port, save a private UTF-8 file named `network.json` (maximum 64 KiB). Keep credentials out of this file.

A trusted [local account launcher](SESSION_SIGNOUT.md) can issue sessions for
the private workstation and revoke them through the loopback portal or the
local Python API.

```json
{
  "schema": 1,
  "services": [
    {"name": "portal", "bind": "127.0.0.1", "port": 8181}
  ]
}
```

Use the existing catalog, live permissions database and verified model settings described above. Follow [runtime SQL setup](SEARCH.md#open-the-verified-databases-at-runtime) to supply the two verified store IDs and the serving login. Also supply `CRAFT_SOURCE` for the source directory and `CRAFT_TOKEN` for a current session via the trusted launcher. `CRAFT_PORT` still selects the SQL port. Start the portal with `python -m craft_app portal --config network.json`. Open `http://127.0.0.1:8181/` only after the process prints `{"ready":true}`. For IPv6 use `::1` and open `http://[::1]:8181/`. On a binding error, check the selected local address, permissions and port. The portal never changes ports automatically.

The configured process checks an authorized exact search, rejects an invalid session and calls its own HTTP listener. Readiness covers those checks. Full semantic search, external access and recovery need separate verification. To add [Knowledgebase](KNOWLEDGE.md), supply its existing operator settings and set `"modules": ["knowledge"]` at the top level. The configured session must also pass a knowledge search in that context. Omit `--knowledge` when using a file. Archive has a [standalone local pilot](https://github.com/gecompat/CRAFT_Archive/blob/main/docs/CATALOG.md#try-the-synthetic-exercise). The configured CRAFT portal loads Knowledgebase only when requested. Archive catalog updates require a caller-provided connection to any installed CRAFT index or portal.

With `--supervised`, keep standard input open until shutdown. The supervisor checks `GET /health` locally at the bound address with the internal Host and no forwarding headers or Origin. It reports session availability without refreshing idle time. For a disposable package check, add `--probe` to the supervised command. This requires loopback and uses only empty in-memory stores and a temporary session. It cannot verify operator data, SQL or a model.

A trusted Python session issuer can pass `session_policy=SessionPolicy(idle_seconds=3600)`
to `Rights.issue` or the local account sign-in methods. Import `SessionPolicy` from
`craft_app.authority`. Durations are positive whole seconds, with idle time at
most the absolute duration and an upper limit of 2,147,483,647 seconds. The
default is 900 seconds idle and 28,800 seconds absolute. The policy belongs to
the new ticket. Input from a browser or request must never select session policy.
Upgrade all processes sharing the authority before issuing customized tickets.
Remembered-browser grants, system mode and factor confirmations keep their own
limits. An earlier ticket expiry also continues to apply.

The trusted remembered-browser adapter can pass an explicit `SessionPolicy`
when resuming a session. A successful current possession proof starts a new
session idle window, with the original grant expiry as a hard limit. The
adapter must continue to verify the current device, factor and access policy.
Enrolling a browser on a ticket with custom limits keeps its configured idle
window and applies the grant expiry as a hard limit.
`RememberedBrowsers.session_window` reads the linked authority deadlines. An
expired idle window for the sign-in grant still prevents another resumption.
Activity in the running session cannot reopen an expired sign-in grant.

A protected operator can use `OperatorFirstActivation` from
`craft_app.operator_activation` for one expressly approved local recipient.
The operator supplies the independently confirmed store and exact
`OperatorActivationGrant`, then keeps that authorization pinned through the
write. The recipient supplies a new password and proves possession of their
privately enrolled factor through the existing `VerifiedActivationFactor`
interface. The timed authority write checks the approved generation and
stores the recipient, their factor, empty document grants and the terminal
receipt together. The recipient can then sign in through the regular
password and factor flow. After a lost acknowledgement the operator reads
`status` for the same grant and reconciles the private factor evidence before
taking another action. This interface is for trusted adapters only.

### Check a prepared synthetic Archive assignment

The local trusted-adapter prototype in `craft_app.archive_assignment` can
assign or revoke one direct grant for an existing account. It expects a
`PreparedArchiveAssignment` naming the already approved owner, assignment
reference and profile digest. The adapter holds that profile and the
administrator's current factor stable throughout the operation. Clients
provide an operation identifier and the expected assignment revision.
The two actions require separate system scopes, `archive-assignment:assign`
and `archive-assignment:revoke`, and the corresponding confirmed system mode.
The account must be active and within its access window when the grant is
added. Revocation can remove a grant already bound to the same existing
account and profile when that account is blocked or outside its access window.

The authority stores the direct grant and its operation receipt in one timed
write. Use `confirm_only=True` with the original operation, revision and
action to check an uncertain result. The same authorized submission returns
the original receipt after subsequent authority activity. The prototype
leaves the prepared profile, source files and drafts untouched and requires
no SQL schema change. It has no portal endpoint.

### File one confirmed PDF with source retention

Use the [trusted single-PDF filing service](ARCHIVE.md#file-one-confirmed-pdf)
to review a proposed filename and confirm a local copy. The receipt confirms
that the original file was retained. Trusted code can then verify the exact
completed placement under a read-only handoff. This pilot uses synthetic PDFs
and the optional Archive package.

After filing, the trusted caller can [register the placement in the local
Archive catalog](ARCHIVE.md#register-one-filed-pdf-in-the-archive-catalog).
Registration and its readback require separately granted catalog rights.

### Register a confirmed batch document locally

The optional in-process Archive adapter offers
`ArchiveService.register_batch_document(token, approval_id, scope, area=..., load_approval=...)`
for the synthetic pilot. The trusted application supplies a single private
`CatalogArea` and a live, actor-scoped lookup for the exact `CatalogApproval`.
The approval binds the CRAFT review handle and revision, the document and its
physical page order, and classification metadata. Inspection and copy must
use the filing grants issued for that exact review handle. Registration uses
its own trusted grant. Clients cannot supply these records as
proof. A fresh Shared `RequestScope` and current CRAFT session are required
on every attempt. `review_filing` still reports whole-file review metadata.

Use an output already confirmed by Archive in that area's transfer journal. All cooperating writers in the
managed area must share its file lease and use the order area lease, transfer
lock, SQLite transaction. Keep the configured scope stable and exclude
non-cooperating writers. The method holds the lease through confirmation of
the catalog commit. Archive verifies the source, stored output and journal
again. A repeated approved request can confirm the same entry after a lost
response. On an unconfirmed outcome, reconcile the approved placement and
catalog before retrying. Diagnostics use safe messages and an opaque
reference when the trusted operator's diagnostic buffer can retain an event.

The call needs the optional Archive package with
`Catalog.register_batch_document`. It only registers a confirmed placement.
Source and output files stay in place. Portal, MCP and configuration entry
points keep their existing behavior. There is no OCR-text or index update.
With CRAFT, Shared and Archive packages available, use
`python -B -m unittest discover -s tests -p test_archive_handoff.py` from the
repository root to exercise the local workflow with fictional files.

For the local batch completion pilot, explicitly initialize an
`OperationStore` in a dedicated private directory and enable completion on the
existing synthetic Archive catalog with `Catalog.enable_batch_completion()`.
On Windows, give the store directory an operator-only ACL before setup.
The internal `ArchiveService.complete_batch` call takes a stable operation ID,
a fresh request scope and session, and a tuple of current approval IDs, exact
transfer jobs and classifications. Supply `pin_approvals(actor, operation_id)`
as a context manager whose lookup returns current `CompletionApproval` records.
Keep that approval view protected against updates until the context exits.
Its lookup must read the pinned approval view without calling the CRAFT Store.

The private store keeps the operation ID and a digest of its source, reviewed
layout, area and exact outputs. Rebuild the live layout and approvals from
authoritative inputs before retrying. `confirm_only=True` confirms an existing
receipt without creating one. At the final catalog callback, CRAFT pins the
local authority and checks the current session, grants and approval expiry
with a five-second admission reserve. The authority and area lease stay pinned
through catalog return. The reserve covers the expected short commit boundary.
OS scheduling and SQLite storage can delay the physical write.

Use one local authoritative Store and cooperating writers for this pilot. The
caller preserves the original source and existing transfers. Exercise the
boundary with `python -B -m unittest discover -s tests -p test_archive_completion.py`.

### Diagnose portal feedback

Follow the next step beside the failed operation. If your token was rejected,
get a current token from the trusted launcher. If a page or statement is
unavailable, use the same guidance whether its reference is stale or access
has changed. For a partial PDF search, try Exact or repeat the search later.
A browser timeout ends the wait for a reply. The server may still be working,
so confirm the session state before repeating an unconfirmed sign-out.

Share an opaque reference, when displayed, with the authorized operator.
Trusted Python callers that own the listener returned by `portal.serve` can
match it in `server.diagnostics()`. The snapshot has at most 128 events from
the last ten minutes. It records safe operation, component, category, cause
when known, and feedback. There is no browser endpoint or persistent log for
these events. A connection failure or a response from an intermediary may
have no portal event. Denials and missing objects share the same outward
response, without an individual reference.

## Connect an MCP client

Register the stdio server as `craft-universe`. This is the name the server
returns in the MCP initialize response.

```json
{
  "mcpServers": {
    "craft-universe": {
      "command": "python",
      "args": ["-B", "-m", "craft_app", "mcp"]
    }
  }
}
```

Use the interpreter with CRAFT and Shared installed. Supply the catalog,
authority, source, model and current session settings through the trusted
launcher described above. Keep credentials and session tokens out of the
client configuration. After initialization, the base server lists `search`
and `open`.

### Interpret MCP failures

If a search is partial, use an exact query for a known phrase or try again
later. If an open returns `Unavailable.`, refresh the search and use a
current result. Ask the operator to check access if the item is still
needed. The same response covers missing and hidden items.

Trusted Python callers embedding the stdio server can supply a
`diagnostic_sink` to `craft_app.mcp.run`. Its in-process events record a
safe operation, component, category, known or undetermined cause, message
and opaque reference. The reference belongs to the diagnostic event. The
stdio client receives the usual MCP reply and can identify the failed
request by its JSON-RPC ID where available. There is no MCP diagnostic tool.
A missing diagnostic or failing sink leaves the client outcome unchanged.

The local Python reference client, `craft_app.probe.run`, distinguishes
session setup failures, lost connections, reply timeouts and unusable
responses. If it reports uncertain delivery or an unusable response,
check the local server before submitting a new request. An unusable response
when opening a page also reports that a search response was received.
The client sends each request once.

For the optional exact-first Python workflow, see the
[progressive search pilot](PROGRESSIVE_SEARCH.md).

## Optional direct HTTPS

Use the current shared library from the same checkout pair. Start in a private directory accessible only to the portal account. On Windows check the parent ACL first. For automatic setup run the first command once, then start the portal with the usual prerequisites.

```text
python -m craft_app.local_tls portal-private
python -m craft_app portal --config portal-private/network.json
```

Open `https://127.0.0.1:8181/` after readiness. For a LAN installation add `--bind` with the machine's private address to the first command. Optionally add `--host portal.example` for a DNS name resolving to that address and `--port 8443`. Use that name and port in the browser.

The new directory contains a one-year self-signed leaf certificate, its unencrypted private key and the plan. Only distribute `portal.pem`. Verify its SHA-256 fingerprint over a separate trusted channel before trusting it on clients. For clients without support for trusting an individual leaf, use an operator-issued certificate. Never ignore browser warnings. Setup leaves system trust, DNS and firewall settings unchanged. Before expiry create another directory, verify the replacement on clients and restart with the new plan. Keep the prior valid plan available for rollback and retire superseded keys securely.

For an existing certificate add these top-level fields to the original plan, keeping the bind address and port consistent with the URL. Supply a PEM chain starting with the server certificate and the matching unencrypted PEM key. The subject alternative name must cover the URL host. Restart after replacement. A failed TLS startup never switches to HTTP.

```json
{
  "external_url": "https://portal.example:8181",
  "tls": {"certfile": "chain.pem", "keyfile": "portal.key"}
}
```

## Explicit LAN HTTP

**Other devices on the network may read or alter credentials, sessions and content.** Only after accepting this risk, set the original portal bind to its private address and add both `"lan_http_acknowledged": true` and `"external_url": "http://portal.example:8181"` at the top level. Use a name resolving to that address. All authorized functions remain available. Never expose this mode to the Internet, including through NAT or port forwarding. A translated source may look local. Require HTTPS for Internet access. Choose only one direct or intermediary mode.

## Optional HTTPS intermediary

A proxy with host-based backend selection can return 503 for an unmatched Host before the portal sees the request. Reject unknown authorities explicitly with 403 at the frontend if consistent status codes are required. Check the original Host before rewriting any headers.


An operator can add both `"external_url": "https://portal.example:8443/library"` and `"trusted_proxy": "127.0.0.1"` to the configuration. Use the public address with a trailing slash, here `https://portal.example:8443/library/`. The intermediary must preserve the complete path and browser Origin. With this configuration, the internal address no longer serves direct browser requests. The operator owns TLS, proxy configuration, firewall rules and protection of the internal HTTP hop.

- Forward requests from the single configured peer IP. Strip incoming forwarding headers. Set both `Host` and `X-Forwarded-Host` to the canonical public authority (here `portal.example:8443`, omit port 443). Set `X-Forwarded-Proto` to `https`. Optional `X-Forwarded-Port` and `X-Forwarded-Prefix` must match the effective port and exact base path. Omit all other forwarding headers, including `Forwarded` and `X-Forwarded-For`.
- POST requires the public origin without a path. Keep the bearer token private. The peer address identifies a trusted network hop. Only use this mode if untrusted processes cannot connect from that address, including on loopback or through address translation. A shared source address cannot identify an individual proxy process.
- Use a separate plan inside each target network. For example, inside a private container network, configure the portal with `"network": "host"` for that namespace, its own private address and the actual trusted peer on the protected hop. The process refuses a portal assigned to another network. Other services can declare a named private network and an optional host-loopback publication in a host plan. These declarations do not create containers, publish ports or start other services. Verify isolation, actual peer addresses and reachability in each context before use.
