"""Safe MCP notices available before the application runtime is imported."""

from contextlib import contextmanager, redirect_stderr, redirect_stdout
import os


_MCP_UNKNOWN = "MCP session could not start. The cause is undetermined. Ask the operator to check the local setup."
_MCP_RUNTIME = (
    "MCP session could not start while loading the local runtime. "
    "Ask the operator to check the required runtime dependencies before retrying."
)


@contextmanager
def _mcp_runtime_imports(enabled):
    if not enabled:
        yield
        return
    try:
        with open(os.devnull, "w", encoding="utf-8") as discard, redirect_stdout(discard), redirect_stderr(discard):
            try:
                yield
            except (ImportError, OSError):
                raise SystemExit(_MCP_RUNTIME) from None
    except Exception:
        raise SystemExit(_MCP_UNKNOWN) from None
