# Uninstall a local CRAFT portal

Run the bootstrap from the approved checkout's `src` directory with a Python
interpreter outside the installation. Use the same private local root and
operator account as in the [installation guide](INSTALL.md#prepare-a-target).
Keep the root and its parent under exclusive operator control for the entire
operation. On Windows this includes access through inherited ACLs.

## Inspect an installation or its remnants

```text
python -B -m craft_app.installer scan-remnants --root PRIVATE_ROOT
```

The scan inventories the named root without starting CRAFT or contacting
its dependencies. You can scan with a damaged or missing portal configuration.
A new installation records the root and lock identities and inventories each
fresh software slot after provisioning. The scan compares the slot with its
local receipt, including file identities and contents, and reports files with
missing evidence separately. Legacy installations and unfinished provisioning
may lack this evidence. Keep unverified entries for operator review. The scan
requires an explicit root and covers that root's installer layout.

The local records depend on the trust in the installation directory. Use a
fresh trusted checkout for the bootstrap, protect the recorded evidence, and
review access to any shared storage before continuing.

## Remove the installation

Stop incoming work and then run `stop` for a serving portal. Wait for the
foreground supervisor and its worker to exit. Close any shell, tool, or other
process using the root, and disable independent launchers that could reopen it.
The installer checks its control and supervisor locks. Confirmation of exclusive
use also covers independently launched programs that use the root.

```text
python -B -m craft_app.installer uninstall --root PRIVATE_ROOT --all
python -B -m craft_app.installer uninstall --root PRIVATE_ROOT --all --confirm PREVIEW_TOKEN --confirm-exclusive-use
```

Replace `PREVIEW_TOKEN` with `confirmation` from the reviewed preview. The
confirmation binds to that root, its current installer metadata and the
identities and contents of the selected software. Changes to the selected
files require review. The full scope removes both portal generations, bundled
modules, the private runtime configuration, installer locks, and the removal
journal. If unknown entries exist, full removal stops for review.

To remove only the portal bundle and its configuration, run both commands with
`--component portal` in place of `--all`. This removes both generations since
the bundle includes its runtime dependencies and optional Knowledge library.
The dedicated root, its installation marker and locks, and unrelated root
entries remain. The result lists remaining root entries so you can verify the
chosen scope.

The installer reports which resources are absent after the operation. For a
full removal, `removed` means the old native installation root was verified
absent from the independent bootstrap. `component-removed` means the confirmed
portal scope was removed. Run `scan-remnants` again if the command reports an
error or you need another check.

## Review services and data separately

The installer provisions the native portal environment. Ollama, Qdrant, model
files, collections, application databases, source documents, and independently
exported files are under operator control. Their ownership, active consumers,
and retention requirements must be resolved separately. The installer also
leaves external TLS material, proxies, service registrations, container
runtimes and other host settings to their owners.

You can request a separate scope review with `--component ollama`,
`--component qdrant`, or `--component models`. Use `--data models`,
`--data collections`, or `--data application-data` to identify a data scope
explicitly. The plan reports these selections as blocked because the native
installer has no exclusive ownership evidence or removal adapters for them.
The same assets appear as protected when you select only installer-owned
resources. The bootstrap does not discover services by contacting them.

## Continue an interrupted removal

```text
python -B -m craft_app.installer scan-remnants --root PRIVATE_ROOT
python -B -m craft_app.installer uninstall --root PRIVATE_ROOT --resume --confirm-exclusive-use
```

After confirmation, the installer writes a local journal before removing any
selected resource. Regular installer commands leave a journaled root alone.
Resume keeps the recorded selection and reconciles already absent targets.
Changed targets, newly added entries inside a selected slot, missing rights,
and unavailable paths can block completion. Review the current state and
restore exclusive access before retrying. Keep the journal and the ownership
records during investigation.

The remover checks each targeted file or directory and removes it individually.
It does not descend into directory links, junctions or mounts. Provisioned
symbolic links, such as a virtual environment's interpreter links, are removed
by their own identities. Shared hard links and unexpected files block removal
of the affected slot. If interruption leaves an empty directory without its
identity and journal, preserve it for operator review.
