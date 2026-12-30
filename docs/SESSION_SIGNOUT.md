# Local accounts and sessions

## Use a local account from a trusted launcher

Use the [verified live SQL authority](SEARCH.md#open-the-verified-databases-at-runtime)
on the trusted CRAFT installation host. Run the initial setup from an elevated
local terminal. If a separate administrator is required, add `--separate-admin`
to the setup command and use the second command to create an everyday account.

```text
python -m craft_app.account_launcher setup sample-owner "Sample Owner"
python -m craft_app.account_launcher add sample-reader "Sample Reader" --administrator sample-owner
```

Setup succeeds once and enrolls recovery as part of the same write. In the
personal account model, administrative actions require the administrator's
password again in the local terminal. In the separate model, the administrator
uses the local administration commands and signs in to applications with the
everyday account. The application session cannot perform these commands.
Provisioning always creates a stable CRAFT actor ID with zero document grants.
The operator assigns and withdraws each actor's access through the existing
rights policy. Login names are case-insensitive ASCII identifiers. Display
name is the only other required profile field. Passwords must have at least
15 characters and fit within 1024 UTF-8 bytes.

```text
python -m craft_app.account_launcher launch portal --login sample-reader
```

Select `mcp` to launch a [`craft-universe` stdio session](PILOT.md#connect-an-mcp-client).
Add `--knowledge` when the optional knowledge store is configured. The launcher obtains passwords through a
private prompt and passes the bearer to the selected local client in memory.
Keep passwords and bearers out of command arguments, configuration and logs.
Windows and Linux use the same local password flow. In a trusted Python
launcher, use `LocalAccounts.for_launcher(rights)` with the live authority.
To switch local accounts from a current session, pass the active bearer as
`replace` to `sign_in`. The authority revokes that session and commits the
new session together. Each new search, source open or module request uses
the current rights policy.

The live authority persists salted scrypt verifiers and session token digests.
Restrict access to the live authority, including its raw database backups and
diagnostics. The portable [recovery record](RECOVERY.md#recovery-controls)
contains neither verifiers, OS bindings nor sessions. Restoring it retains
document policy for the original actor IDs. Provisioning a new local account
after that recovery creates a distinct ID. Use the procedure below to recover
administrative access to the existing live authority.

## Prepare one personal invitation

A trusted application adapter can call `FirstActivation.prepare_and_issue`
with one fresh user-creation confirmation. Its server-side administrator pin
must hold the exact approval through the authority's write decision. The
adapter selects the creation scope and retains the attempt's opaque
reference and invitation revision before calling. The authority reserves
the unused login and records its invitation in one write. The recipient
creates a personal password and enrolls a personal factor during activation.

The confirmed call returns the invitation once. Share the reference and the
invitation privately with the intended recipient. After a lost reply,
read `FirstActivation.status` with the original reference and account fields
and compare the returned revision with the attempted revision. Status does
not return the invitation. To replace a confirmed but lost invitation,
confirm a separate `issue` action against the observed revision.

## Use a fully authenticated portal session

A trusted portal adapter can bind the verified initial MFA event to the ticket
in the same sign-in write. It supplies the current factor identity for the same
account at each protected action. System operations check their exact grant and
the current account and ticket deadlines. Password-only and remembered-browser
tickets carry ordinary session access.

For local account operations, the adapter uses the exact creation grant to
request a one-use confirmation bound to the operation, account fields and
reference. Invitation changes also bind their applicable revisions and
expiration. The write consumes that confirmation in the same authority update.
The recipient completes their existing personal activation with their own
password and factor.

## Optional operating system proof

Run the launcher directly under the everyday OS account. To opt in, link the
account after entering its CRAFT password, then launch without `--login`.

```text
python -m craft_app.account_launcher link-os sample-reader
python -m craft_app.account_launcher launch portal
```

On Windows, the launcher reads the interactive process's account SID from
its primary access token and binds it to the Windows installation. Renaming
the account preserves the SID. Reusing the name for a new account gives it a
different SID. On Linux, a reusable UID alone is insufficient. The launcher
verifies that it runs under the session leader's UID and binds to the kernel
session leader's lifetime and boot. It can start later clients within that
same OS session. After a new OS session or reboot, use password sign-in or
explicitly renew the link using `link-os sample-reader --replace-link`. This
preserves the CRAFT ID and revokes the previous link's sessions. Linux setups
that require unattended sign-in across OS sessions need a separate persistent
identity provider. An unsupported or unconfirmed native proof leaves password
sign-in available.

The authority stores a digest of the binding. Both sign-in paths use the
same CRAFT actor ID. A native identity linked to a different account remains
blocked. Sign-out or replacement of a linked account's session disables
automatic sign-in across launcher restarts. A fresh password and OS proof can
reenable the link. Identity proof comes from the current launcher process.
The launcher has no remote authentication endpoint. HTTP headers, supplied
user information and supplied process IDs cannot establish native identity.
Run it on the installation host, outside impersonating services and mapped Linux
user namespaces. Account removal on the operating system should terminate that
account's OS sessions.

## Restore local administrative access

Use the enrolled installation host and the expected SQL authority. Open an
elevated Windows administrator terminal or a full Linux root terminal on that
host. The check uses the Windows process token or Linux process credentials
and effective capabilities. Keep the installation's machine identity unique
and protect the authority store from direct writes by ordinary accounts.

```text
python -m craft_app.account_launcher recover-admin sample-owner
```

Enter and confirm a new administrative password. The launcher verifies host
authority and commits the credential, native sign-in suspension, removal of
all sessions for that identity and an audit entry together. This keeps the
administrator's CRAFT ID. The replacement credential authorizes local
administrative commands such as `add`. Document grants, source rights and
encryption protections keep their current policy. The replacement credential
cannot open an application session or link a native identity. In the personal
account model, recovery also disables that account's previous everyday access.
The recovery command issues no bearer.

On an earlier installation, use `enable-recovery sample-owner` from the
elevated host while the account's password is available. If the older store
has no designated administrator, `--adopt-legacy-admin` explicitly assigns that
account after confirming its password. This adoption is available only before
an administrator has been designated. Recovery depends on that enrollment.
An earlier store with both missing enrollment and lost credentials still
requires a separate authorized migration. Recovery of the catalog, a protected
archive, or a lost factor uses its own procedure.

## Sign out of one session

Trusted local Python callers can use `Rights.sign_out(token)` with the current
bearer token and the same rights store that issued it. The API returns `True`
after it commits removal of that session record. An invalid input, an unknown
token or a repeat call returns `False` without changing the store. A stored
expired token can also be removed. Storage errors can propagate, and persistent
write contention raises `RuntimeError` after bounded retries. Treat an exception
as an unconfirmed outcome.

The authority stores the token digest. Pass the original token in memory and
keep it out of command arguments, configuration, logs and exception messages.
Sign-out updates the authority's storage generation. Other sessions, including
those of the same reader, retain their records and permissions. When a local
account has an OS link, the same commit also disables automatic sign-in.

Attempts to start a request with the removed token are denied after the commit.
A request admitted before that commit can finish with the authorization and
source revisions bound at admission. This applies to search, source anchors and
knowledge reads. For a persistent rights store the removal applies across
connections and after reopening the store. An in-memory store has process-local
lifetime. See [recovery](RECOVERY.md) for portable backups.

The unconfigured `python -m craft_app portal` command enables **Sign out** on
its loopback portal. A trusted launcher can enable the same endpoint with
`portal.serve(catalog, token, local_sign_out=True)`. It requires the existing
portal bearer, its own origin and an empty JSON object. The portal clears its
visible results immediately and reports whether the authority confirmed the
sign-out. Posting again with the same portal bearer confirms that its session
is already absent. A storage error returns an error response and leaves the
outcome unconfirmed. Network-configured portals keep their current behavior.
A trusted launcher can sign out a token used by MCP through the same Rights API.


## Block an account or remove a group membership

From the same trusted local terminal, use the local administrator's login.
The launcher prompts for the administrator password.

```sh
python -m craft_app.account_launcher block sample-reader --administrator sample-admin
python -m craft_app.account_launcher remove-membership sample-reader sample-group --administrator sample-admin
```

Blocking ends all sessions for that account and prevents new sign-in. The last
local administrator cannot be blocked. Removing a membership leaves the account
and its sessions active and preserves direct grants and other memberships.
Access is checked again on the next independent request. These operations cover
access in the CRAFT base. Module coordination, scheduling and handover are
separate.

## Preview a departure

Run a read-only preview from the trusted local administrative terminal. Use
`regular` for a planned full departure, `immediate` for an urgent full
departure, and `partial` with exactly one current group membership.

```sh
python -m craft_app.account_launcher analyze-departure sample-reader regular --administrator sample-admin
python -m craft_app.account_launcher analyze-departure sample-reader partial --membership sample-group --administrator sample-admin
```

The terminal previews the base's configured document grants after denials and
retirements. It reports separately whether the account is already blocked.
It does not schedule an operation, end sessions or transfer anything. Use
`block` directly when a block is needed before analysis or handover completes.

A trusted application host can supply expected modules to
`LocalAccounts.analyze_departure(..., adapters=...)` as a mapping of module
names to read-only adapters. Include unavailable expected modules with a
`None` value. The terminal marks its coverage as `base_only`. Each adapter receives the
target actor identifier, mode, selected membership, base authority revision and
base block state. It returns a `ModuleImpact` with opaque references for ending
and retained rights, affected responsibilities and transferable business
objects. Return only business references in scope, without personal content,
preferences, account credentials or protected object contents.

An empty `ModuleImpact` confirms there is nothing to report. A missing,
failed or invalid report remains pending. Completeness applies to the expected
modules in this run. Once the base account is blocked, each module reports
whether its own block effect is confirmed for this actor and scope. Adapters
check that effect afresh for each report. Pending module analysis and
unconfirmed blocking remain visible separately. Run the preview again when
the base authority changes. Reports are point-in-time checks and carry no
permission to execute a departure or handover.
