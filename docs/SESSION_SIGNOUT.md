# Local accounts and sessions

## Use a local account from a trusted launcher

Use the live `Rights` authority from the same catalog as the client. A trusted
operator provisions an account by calling `LocalAccounts(rights).provision(login,
display_name, password)`. Use `first=True` for setup that must succeed only when
the account directory is empty. The operation returns a stable CRAFT actor ID
and starts with zero document grants. The operator assigns and withdraws access
separately using the existing rights policy and the returned ID. Login names are
case-insensitive ASCII identifiers. A display name is the only other profile
field required. Passwords must have at least 15 characters and fit within
1024 UTF-8 bytes.

A trusted local launcher obtains the password through a private input prompt
and calls `accounts.sign_in(login, password)`. It passes the returned bearer
directly to the selected local client in memory. Keep passwords and bearers out
of command arguments, configuration, logs and exception messages. Windows and
Linux use the same local password flow without an external identity provider.
To switch local accounts from a current session, pass its bearer as `replace`.
The authority commits the new session and revokes the previous one together.
Other sessions keep their own records. Each new search, source open or module
request still uses the current rights policy.

The live authority persists salted scrypt verifiers and session token digests.
Restrict access to the live authority, including its raw database backups and
diagnostics. The portable [recovery record](RECOVERY.md#recovery-controls)
contains neither verifiers, OS bindings nor sessions. Restoring it retains
document policy for the original actor IDs. Provisioning a new local account
after that recovery creates a distinct ID. Recovery of a lost account or
administrative access requires a separate procedure.

## Optional operating system proof

An explicitly trusted, in-process platform adapter can supply
`verified_os_identity` when constructing `LocalAccounts`. It must verify the
current authenticated OS caller and return the pair of its authority instance
and a stable subject that the issuing authority cannot reassign. The adapter
must return no proof when identity, authority or caller binding is uncertain.
Usernames, reusable numeric account identifiers, environment variables, network
addresses and request headers cannot establish this proof. No native platform
adapter is enabled by this release. The OS sign-in path runs only when a
launcher installs an adapter meeting this contract.

The launcher links the two paths with `accounts.link_os(login, password)` after
the user chooses to link them. This verifies the local password and the
current OS proof again. Both sign-in paths resolve to the same CRAFT actor ID.
Conflicting identities are denied. `accounts.sign_in_from_os()` takes no user
identifier. Explicit sign-out or replacement of a linked account's session
disables automatic sign-in for that account, including after launcher restart.
Separate password sign-in remains available. The user can explicitly reenable
the matching OS link with a fresh password and a fresh verified OS proof.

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
