# MCP diagnostics

## Start failures

The direct MCP command and the local account launcher report session setup
failures on standard error and exit with status 1. Standard output stays
empty. Check the required local settings and approved files for a
configuration failure. For an access failure, confirm sign-in and access
with the operator. If the cause is undetermined, ask the operator to check
the setup before retrying. These notices have no reference because the
session journal is not available during setup.

## Session diagnostics

The local MCP server keeps up to 128 recent diagnostic events in each
process-local session journal. Events expire from the readable journal after
ten minutes and are discarded when the session ends. The journal tracks
protocol errors, failed tool calls and response handling, failed final access
checks, and search results marked partial.

Each event carries an opaque internal reference, a fixed operation label,
component, category, sanitized cause, and reply message and code where
applicable. If the underlying operation supplies no trustworthy cause, the
event records that it is undetermined. A partial event describes the result's
existing flag. It carries no evidence or details about omitted sources.

Trusted Python hosts can supply a synchronous diagnostic_sink callback to
craft_app.mcp.run. Use a fast, in-memory callback available only to authorized
operators. The standard CLI starts without a callback. There is no client tool,
HTTP route, file, or console diagnostic output. Request IDs, arguments,
credentials, document identifiers, source paths, exception text, and tracebacks
stay out of events. The internal reference grants no access. Missing and
forbidden items retain the same reply and receive the same diagnostic
classification.

The portal continues to diagnose its own requests through its own journal.
This journal describes MCP request handling up to preparation of the reply.
It does not establish that the client received the bytes or diagnose stdio
transport failures. If an operator sees a timeout or unknown
failure, check the operation's configured dependencies before repeating the
read. If a reply is partial, use only its returned evidence and check the
configured search capabilities before requesting another result. Diagnosis
failures do not change the result or authorization decision.
