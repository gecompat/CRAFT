# Share a model pool across CRAFT workers

The configured portal and stdio launcher use `CRAFT_MODEL_POOL=legacy` unless the operator chooses `distributed`. Both modes use the verified SQL authority. The distributed mode uses one SQL admission queue across participating model workers. Search requests have priority at safe boundaries, with a bounded burst so waiting background work can make progress. CRAFT indexing uses one lease per passage, so a model invocation runs to completion before another worker can use that slot. Indexing then continues at the next passage.

## Provision and start

1. Use matching reviewed builds of CRAFT and CRAFT Shared. Identify every process that uses the physical model capacity, including older executables and independently started tools.
2. Stop and drain the existing workers in a maintenance window. Verify that pending model work ended before provisioning. Every worker must use the same verified SQL authority and its `model` pool for this physical capacity.
3. Use the approved CRAFT Shared source to apply `docs/resource_pool.sql` once to the verified authority database. Choose bounds the model host can actually support. Create a row named `model` using [the Shared provisioning example](https://github.com/gecompat/CRAFT_Shared/blob/main/docs/INTEGRATION.md#coordinate-a-shared-model-pool-through-sql-server). Provide the application account access to the coordination tables, including visibility and read access to the model row in both modes.
4. Set `CRAFT_MODEL_POOL=distributed` in the trusted launcher on every participant. Start the workers and check search and indexing. An unprovisioned or unavailable authority fails closed.

A configured current legacy worker checks the model row under its exclusive model lock and declines to run when the row exists. A distributed worker holds a compatible shared SQL lock while it has a pending or running claim. It refuses to start model work when an exclusive legacy lock is already held. Keep older builds stopped during distributed operation. Those builds cannot check the durable mode marker and may attempt legacy work if an application lock session is lost.

## Optional resource-host integration

An application embedding CRAFT can explicitly use a `DistributedSqlGovernor`
with Shared's `ResourcePool(..., distributed=governor)` and `ResourceHost.slot`.
This requires a Shared build with distributed resource pools and live route
checks. The host can supply a live route guard independently of the request's
authorization guard. Shared checks the route while waiting and at cooperative
lease checks. A revoked route stops the work at a check and follows normal claim cleanup.
The SQL authority check and mixed-mode lock still apply.

Pass `capacity_controller` to the governor constructor only for the controller
assigned in the existing SQL pool row. Shared validates the controller and
bounds before updating capacity. Existing callers can omit both options,
including with Shared builds that lack these interfaces. Explicit use with
an incompatible Shared build fails. The portal and stdio launchers retain
their existing mode and configuration.

## Check and return capacity

Run the Shared cross-process tests and the two-host SQL probe in a disposable authority as described in the [Shared integration guide](https://github.com/gecompat/CRAFT_Shared/blob/main/docs/INTEGRATION.md#coordinate-a-shared-model-pool-through-sql-server). Compare wait times by class and verify that the foreground uses the available slot while the import is waiting, then verify that import resumes once. Run the application adapter tests with `python -B -m unittest discover -s tests -p test_pool.py`. Use a separate approved synthetic pilot to exercise application search and indexing against the selected authority before any rollout.

If a worker exits unexpectedly, the running claim remains recorded until the operator verifies that the worker and any external operation no longer use capacity. Use the Shared reconciliation interface with that confirmation. A capacity limit is a count of approved model slots. Enforce physical CPU, GPU and memory isolation at the resource host separately.

To roll back, first stop and drain both modes and reconcile any stranded claims. Verify no worker can use the pool. Retire the `model` row and its replay records in the same maintenance window after retaining any required approved evidence. Set every launcher back to `legacy` before restarting. Preserve unrelated pool rows and authority data.
