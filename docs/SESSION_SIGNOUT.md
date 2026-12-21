# Sign out of one session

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
those of the same reader, retain their records and permissions.

Attempts to start a request with the removed token are denied after the commit.
A request admitted before that commit can finish with the authorization and
source revisions bound at admission. This applies to search, source anchors and
knowledge reads. For a persistent rights store the removal applies across
connections and after reopening the store. An in-memory store has process-local
lifetime. See [recovery](RECOVERY.md) for portable backups.

This operation is available on the Python rights API. Browser, MCP and identity
provider sign-out require their own integration.
