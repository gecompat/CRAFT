# Uninstall a local CRAFT installation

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
An inventory with `complete: false` includes resources whose ownership or
current state could not be verified.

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
files require review. The full scope selects both portal generations, bundled
modules, the private runtime configuration, and any installer-managed portable
programs. If unknown entries exist, full removal stops for review. Remember to
choose any managed data you intend to remove separately. The installation
marker and locks remain available for later removal if managed data is retained.

To remove only the portal bundle and its configuration, run both commands with
`--component portal` in place of `--all`. This removes both generations since
the bundle includes its runtime dependencies and any optional Knowledge or
Archive libraries.
The dedicated root, its installation marker and locks, and unrelated root
entries remain. The result lists remaining root entries so you can verify the
chosen scope.

The installer reports which resources are absent after the operation. For a
full removal, `removed` means the old native installation root was verified
absent from the independent bootstrap. `component-removed` means the confirmed
partial scope was removed. Run `scan-remnants` again if the command reports an
error or you need another check.

To remove only the Archive wheel from the active generation, update with an
approved manifest and wheel inventory that omit Archive and retain the other
packages you use. This leaves data in place. The immediate predecessor keeps
its packages for rollback until the next successful update replaces it.
See [offline installation](INSTALL.md#include-archive-in-an-offline-installation)
and [update and recovery](INSTALL.md#update-and-recover).

## Review services and data separately

The [optional component setup](INSTALL.md#provision-an-optional-portable-component)
creates an isolated portable instance with a sealed program and a dedicated
data directory. Stop that instance and its clients, and confirm the instance
and data location have no independent users. Keep other applications and
operators from opening or writing these locations throughout the operation.
You can leave the portal serving while removing an optional component if it
doesn't use that instance.

The exclusive-use flag records your confirmation for the reviewed scope.
The installer checks filesystem evidence and installer locks. Process
discovery and network-client detection remain the operator's responsibility.
If you find a running instance, a new consumer or a shared path, defer
confirmation until you have established exclusive ownership and use.

```text
python -B -m craft_app.installer uninstall --root PRIVATE_ROOT --component qdrant
python -B -m craft_app.installer uninstall --root PRIVATE_ROOT --component qdrant --confirm PREVIEW_TOKEN --confirm-exclusive-use
```

To erase the Qdrant collections as well, add `--data collections` to both
commands. For Ollama use `--component ollama` and optionally `--data models`.
Use the corresponding data flags with `--all` for full removal. A preview
binds the confirmed data scope to the verified directory identity and current
file contents. Put only instance data in that directory. Links, mount points,
shared hard links, changed ownership evidence and unrecognized installer
entries require review.

`software-removed-data-retained` identifies the retained data in
`retained_data`. After the program is gone, a later preview and confirmation
using only its `--data` flag can remove the retained data and its local
ownership record. Use `--all` with the appropriate data flags if you also want
to remove the installation metadata.

The bootstrap leaves existing and external services, operator-managed models
and collections, application stores, independently exported files, system
registrations and container resources to their owners. Protected targets are
never contacted to obtain additional information. A direct selection without
installer ownership evidence is blocked. A paused or disabled external
instance requires no action from the bootstrap.

For a dedicated Qdrant or Ollama container created by CRAFT's container CLI,
use the [container service workflow](CONTAINER_SERVICES.md#stop-and-remove-an-instance).
Remove independently provisioned container instances separately from the
native installation.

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
