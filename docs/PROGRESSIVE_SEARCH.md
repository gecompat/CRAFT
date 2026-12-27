# Progressive search pilot

The Python pilot uses an existing in-memory `Catalog`, its local Shared
`Governor` and the caller's current session. Start with a phrase for which an
exact source page can be useful on its own. Set `followup=True` only when there
is a specific need for related evidence beyond the exact result. The pilot
uses the catalog's configured model. Use a catalog with an approved local model and synthetic sources. The existing [portal and MCP search](PILOT.md#connect-an-mcp-client) still support exact, semantic and hybrid queries on demand.

```python
from craft_app.progressive_search import ProgressiveSearch

# Keep this object alive while the application can check or cancel the job.
pilot = ProgressiveSearch(catalog)
initial = pilot.start(token, "spill valve", followup=True, budget_seconds=5)
job = initial["job"]
if initial["exact"] is not None:
    show_exact(initial["exact"])

# In a later status callback, make one check and return to the caller.
def check_followup():
    if job is None:
        return None
    feedback = pilot.status(token, job)
    show_status(feedback["message"])
    if feedback["state"] == "finished":
        return pilot.result(token, job)["evidence"]
    return None

# In a cancel callback, call pilot.cancel(token, job) if job is not None.
# At application shutdown, call pilot.close().
```

`catalog`, `token`, `show_exact` and `show_status` belong to the embedding caller. For example, look up the location of the spill valve first, then ask for related evidence only if you also need a shutoff procedure. `start`
returns `job`, `exact` and `followup`. `exact` has at most one hit and is
available without waiting for hybrid search. A rejected start returns
`job=None` and `exact=None`. With the default `followup=False` or without
an exact hit, the pilot schedules no additional work. Keep the pilot open
while the caller may check, cancel or retrieve a follow-up.

`status(token, job)` returns a state, a message and an opaque reference when
appropriate. The `finished` state means the attempt ended. It says nothing
about whether an additional page is suitable for the caller. `result(token,
job)` returns `followup` and either `evidence=None` or a separate evidence
object with `first` and `supplement`. Both carry document, revision, page and
anchor. The supplement includes text from the newly admitted request. Treat it
as a possible candidate that passed access and source integrity checks. Open its cited page and check that it addresses the same equipment and conditions before using it. The first result remains separate.

The pilot offers at most one new candidate from the hybrid result. Retrieval
binds both pages in a new catalog request, matches both references and checks
the current source bytes. Incomplete follow-ups, absent candidates and
missing or revoked evidence can all yield the same neutral response. An
already admitted request keeps its bound decisions. A separate retrieval
begins with fresh decisions. A later change may invalidate evidence that
has already been delivered.

## Scheduling and lifetime

Each pilot runs at most one follow-up at a time. A busy pilot can still return
an exact result and skips additional work.
Each follow-up model step, including reranking, uses a background slot from
the same Governor used by ordinary interactive searches.

The follow-up budget includes queueing and execution checkpoints. It may be
set between zero and 30 seconds, exclusive of zero. `cancel(token, job)`
wakes queued work and prevents a new model step or delivery from a cancelled
attempt. A synchronous model call already in progress may have to return
before the slot is released. During that interval the pilot can report
`cancelling` or `budget_elapsed`. Closing the context cancels and joins its
worker. The embedding caller should use local models that return in bounded
time.

The pilot holds up to eight jobs in memory. An identical phrase in the same
session is deduplicated while its job is retained. A completed job can be
removed with `forget(token, job)`. Completed jobs expire after five minutes
and the oldest completed entry may be evicted to make room. Work in progress
keeps its slot in the job table. The pilot keeps a process-keyed phrase digest
for deduplication after the worker releases the phrase. Job ownership is bound
to the originating session, including for status, cancellation and removal.

Trusted embedding code can call `diagnostics()` for up to 32 safe events
while the pilot is open. They carry the operation, category, known cause or
an undetermined cause, safe text and a reference where available. A failed
diagnostic does not change delivery. The browser portal and MCP continue to
use their existing search interfaces. This pilot adds no endpoint or service.
