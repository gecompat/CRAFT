# MCP diagnostics

## Start failures

The direct MCP command and the local account launcher report session setup
failures on standard error and exit with status 1. Standard output stays
empty. Check the required local settings and approved files for a
configuration failure. For an access failure, confirm sign-in and access
with the operator. If the cause is undetermined, ask the operator to check
the setup before retrying. These notices have no reference because the
session journal is not available during setup.

If the MCP command cannot load its runtime, check the installed dependencies
with the operator. The command keeps import output out of stdout and reports
a fixed notice on stderr. Python callers importing the modules still receive
the original import exceptions.

## Session diagnostics

The local MCP server keeps up to 128 recent diagnostic events in each
process-local session journal. Events expire from the readable journal after
ten minutes and are discarded when the session ends. The journal tracks
protocol errors, failed tool calls and response handling, failed final access
checks, search results marked partial, and terminal stdio failures.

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

If an operator sees a timeout or unknown failure, check the operation's
configured dependencies before repeating the read. If a reply is partial,
use only its returned evidence and check the configured search capabilities
before requesting another result. Diagnosis failures do not change the result
or authorization decision.

## Stdio termination

Normal end of input closes the session without a failure notice. A read
failure ends the session. A write or flush failure leaves delivery of the
current reply unconfirmed. Stop serving the session and check the client
connection before starting a new request. The server never retries a failed
reply.

The CLI exits with status 1 and reports the transport outcome on standard
error. Standard output remains the response channel. CLI replies are written
without a pending Python output buffer to flush again during shutdown. The
CLI notice carries no diagnostic reference.

For Python hosts, `mcp.run` propagates the original stream error. The host
owns its streams and cleanup. A configured trusted sink can receive the
failed operation (`read`, `write` or `flush`) and safe cause from the
existing session journal. A recorded reply or a successful write is not
confirmation that the client received it.
