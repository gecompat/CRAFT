# Install and update a local portal from approved wheels

Use this procedure to run one CRAFT portal with Shared on Windows or Linux.
The installer maintains a private directory and supervises a child process.
It does not register a system service, create databases, migrate data or
configure a proxy, firewall or container runtime.

## Prepare a target

- Use an approved checkout with Python 3.10 or later, `venv` and `ensurepip`.
  Run the commands below from its `src` directory. The bootstrap uses the
  standard library. Keep this checkout separate from the managed environments.
- Use a dedicated operator account. Choose a new local directory under a
  protected parent, without links, on storage supporting exclusive locks
  and atomic replacement. Restrict its contents, the wheelhouse and the
  approval record to trusted operators. On Windows, set restrictive inherited
  ACLs beforehand. On Linux, an existing empty root must belong to the
  operator and allow no group or other access. The installer does not change
  existing permissions. Anyone able to change these files can control the service.
- Allow space for the active and previous installations, a candidate, the
  copied wheels and temporary installation files. Keep Python and native
  runtime dependencies available for both the candidate and the fallback.
- Obtain a target-specific directory of wheels and an independently approved
  UTF-8 manifest. Use one compatible wheel per distribution, including all
  dependencies. Do not mix builds for different platforms or include pip.
  Never generate approval from an unverified download.

The manifest is one JSON object. The following is a template. Replace every
placeholder and list all dependency wheels.

```json
{
  "schema": 1,
  "release": "workshop-1",
  "commits": {
    "craft-evidence": "<approved source commit>",
    "craft-evidence-shared": "<approved source commit>"
  },
  "wheels": {
    "<application wheel filename>": "<approved SHA-256>",
    "<shared wheel filename>": "<approved SHA-256>",
    "<dependency wheel filename>": "<approved SHA-256>"
  }
}
```

Use a public release label of up to 64 letters, digits, periods, underscores
or hyphens starting with a letter or digit. Commit IDs and SHA-256 digests
use 40 and 64 lowercase hexadecimal characters respectively. For each
optional package you select, include its wheel and its source commit
(`craft-knowledge` or `craft-archive`). The operator attests
the link between the source commits and the approved builds. The installer
checks the copied bytes against the manifest and records the inventory in
the private slot receipt. It cannot authenticate the manifest itself.

## Preview a local installation in the browser

From an environment with CRAFT and its matching Shared package already
available, use the target Python interpreter to start the preview. The
launcher supplies the approved local wheelhouse and manifest before opening
the browser.

```text
python -B -m craft_app.install_preview --wheelhouse WHEELS --manifest approved.json
```

The **Setup overview** identifies the suggested port or the port submitted
for the current check. It shows the scope of the preview and what to confirm
separately before installation. Choose a portal port and run the checks.
The results show the offline package result and whether the port can be
bound on this device at the time of the check. An available port is released
immediately and can be claimed before installation. The existing installer verifies the files and
network plan again during installation. The preview does not install packages
or check credentials, provision services, validate LAN or TLS access, or
write configuration.

A trusted local launcher can also pass `--target-root PRIVATE_ROOT` to check
an unused installation location alongside the selected package bundle and
port. The preview reports the location check without displaying the path.
On Linux, use a plain path on local storage under a private directory you
own. On Windows, the check compares the plain path and its directory
identities. Verify the inherited folder permissions separately before
installation. Reopen the preview after changing the location or package
selection. These checks describe what was observed during the preview.

The preview opens the default browser on a separate temporary loopback port.
Keep the printed URL private. Use `--no-browser` to print the URL for a local
browser or a test driver. Select **Close preview** and wait for confirmation.
You can then close the tab. Ctrl+C in the launcher also ends the preview.
On WSL, use a browser that can reach the same local listener.

On a blocked check, expand **Local diagnosis** in that preview result. Its
reference ties the safe cause and the displayed message to that check
attempt. The reference does not open a separate page or grant access.
Diagnosis is part of the current protected response only and is not logged
or retained by the launcher. If diagnosis is unavailable, the result and
next step remain visible. Repeating the checks creates a fresh preview.

### Prepare a desktop starter for the preview

From the approved CRAFT and Shared environment, a local package preparer can
create a starter in a new directory under a private, local parent:

```text
python -B -m craft_app.preview_starter prepare --wheelhouse WHEELS --manifest approved.json --output PREVIEW_PACKAGE
```

Open **CRAFT Preview.lnk** on Windows or **CRAFT Preview.desktop** with the
desktop's normal launcher on Linux. Keep `preview-launch.py` in the same
package directory. Windows uses the matching `pythonw.exe`, Tk and the
system folder picker. Linux uses GIO-compatible desktop launching and the
existing GTK 3 library. Both require a working graphical session and a local
graphical browser. On WSL, the GTK session and browser must be able to reach
the same loopback listener. The starter needs no online package source.

Choose an existing parent folder on the computer running the starter. The
next dialog shows the computer and that location, then suggests `CRAFT` as
the child folder name. If that name already exists, enter another unused name.
Cancel either dialog to return without opening the preview. The chosen name
is used only for the existing read-only location check. Select **Run checks**
to see the package, port and location results, and **Close preview** to end
the listener.

The generated files are tied to the absolute paths of the prepared Python,
approved CRAFT and Shared modules, manifest, wheelhouse and launcher script.
Keep the package at its prepared location and those paths under trusted
local control. A copy of the desktop shortcut still points to the original
launcher and keeps the original package binding. The launcher checks its own path
before importing CRAFT and refuses to run from a copied, moved or redirected
script path. If the original is gone, prepare a new package at the intended
location. The starter checks its Python
executable and the approved manifest and wheels before opening the preview.
The approved package manifest supplies the wheel checksums. The launcher
uses the recorded module locations with an isolated Python import path.
An approved checkout used as a source must stay protected by the operator.
If the bundle, module locations or interpreter change, prepare a new starter
in a fresh package directory. An early script or module check failure shows
that instruction in a local dialog when desktop access is available, or on
standard error when attached. If the bound Python executable is missing,
the desktop handles the failed launch before the starter can display a
message. Restore the approved environment and prepare a new starter.
The supplied location is checked separately each time the starter is opened.

### Install a local verification copy from the desktop

An operator preparing a package can use the same approved Python, manifest
and wheelhouse to create a separate local setup starter:

```text
python -B -m craft_app.preview_starter prepare-install --wheelhouse WHEELS --manifest approved.json --output SETUP_PACKAGE
```

Open **CRAFT Local Setup.lnk** on Windows or **CRAFT Local Setup.desktop**
on Linux. Keep `local-setup-launch.py` and the package inputs at their
prepared locations. On Windows choose a short path for a new folder under
an existing private folder inside your Local AppData area. Setup checks
the owner and access rules of the parent and the new folder. It requires
inheritable full control for your account as the owner and allows entries
for SYSTEM and Administrators. If the check fails, choose another private
parent folder.
The selected location is on the computer running local setup. After you
choose a parent folder, confirm or replace the suggested child name. Setup
creates the child folder only after you confirm the installation.
Setup leaves existing permissions unchanged. On Linux choose a new folder
under a private local directory you own, from your regular account. Keep
the selected directory and prepared inputs under your control during setup.
The starter binds the confirmed loopback plan and manifest to the candidate
before it starts the portal and rechecks them before it commits the result.

Choose a local portal port. Review the release, package versions, target
and port in the confirmation dialog. Cancel to leave the target untouched.
Confirm to install the approved wheels offline, start the real portal in
probe mode and check its health over loopback. Wait for the result dialog.
On success the installed generation is verified and stopped. No system
service or automatic startup is configured. This is the same synthetic
installation as `install --probe` below. It uses no operator data.

Setup refuses an existing target. If a failed attempt can be fully verified
and removed, you can reopen setup and try again. If the target's identity,
protection or exclusive installer ownership can no longer be verified,
setup stops its test portal and preserves the candidate and transaction
record for review. Keep the folder and use the
[installer inventory and removal procedure](UNINSTALL.md#remove-the-installation)
before retrying. To check or start a successful installation again, use the
[status and serve commands below](#check-the-packages-without-operator-data).

## Qualify wheels before installation or update

Use the same Python interpreter and target platform that will run the
installer. Run this command from the approved checkout's `src` directory.

```text
python -B -m craft_app.installer preflight --wheelhouse WHEELS --manifest approved.json
```

Preflight reads the manifest and wheels without an installation root or a
network connection. It checks the listed hashes, the CRAFT and Shared
inventory (including selected Knowledge and Archive wheels), wheel metadata,
platform tags, Python requirements and the versions required by the active
dependency markers. It follows requested dependency extras and rejects
active direct URL requirements. It uses the interpreter's trusted
`ensurepip` bundle for packaging rules and never imports the reviewed wheels.

On success the command exits with status zero and prints a JSON object
with `preflight`, the release label, the wheel count and the approved
application versions. A failed check exits with status one and prints a
JSON object with an `error` field to standard error. Keep the wheelhouse
protected during verification and installation. Installation rechecks the
copied files and still verifies dependency installation, native imports,
the network plan and portal startup.

### Include Archive in an offline installation

Add the approved `craft-archive` wheel at version `0.1.0.dev2` and its
SHA-256 to `wheels`, and its source commit to `commits`. Preflight checks
that the wheel contains the `craft_archive` package. Use the same approved
manifest and wheelhouse for `install` or `update`. The package is installed
in the selected portal generation. Leave Archive out of the runtime
`modules` setting. Archive integration in the portal is pending, and the
installer starts no Archive service. Knowledge can be selected independently.

## Check the packages without operator data

Save this complete example as `network.json` in your private working area.
Replace the example paths in each command. Select a free loopback port.

```json
{
  "schema": 1,
  "services": [
    {"name": "portal", "bind": "127.0.0.1", "port": 8181}
  ]
}
```

```text
python -B -m craft_app.installer install --root PRIVATE_ROOT --config network.json --wheelhouse WHEELS --manifest approved.json --probe
python -B -m craft_app.installer serve --root PRIVATE_ROOT
```

Installation creates a separate virtual environment. It installs only the
listed wheels offline with hashes, checks dependencies with `pip check`,
compares installed versions and loads the entry point. Knowledge requires
the explicit expiry callback contract. The installer validates the network
plan with the candidate's Shared package, probes host bindings and starts
the real worker. It requires the worker's readiness response and a successful
local health request over the selected transport before committing the generation. The install
command leaves the portal stopped. A successful report shows `"probe": true`,
`"running": false`, versions, origins and binding summaries.

The foreground `serve` command prints `{"ready": true}` after startup.
The probe uses an empty in-memory catalog and a temporary session. It
requires loopback, offers no operator login and cannot verify SQL, models
or access to operator data. The choice is fixed for the lifetime of the root.
Exercise the following commands in another terminal from the same checkout.

```text
python -B -m craft_app.installer status --root PRIVATE_ROOT
python -B -m craft_app.installer restart --root PRIVATE_ROOT
python -B -m craft_app.installer stop --root PRIVATE_ROOT
```

Wait for the foreground command to exit. Follow the [uninstall preview and confirmation](UNINSTALL.md#remove-the-installation)
to remove the disposable root.

## Provision an optional portable component

Use an independently approved, extracted portable Qdrant or Ollama bundle
for this platform. The bundle directory must contain the component executable
at its root or in `bin`, with its required libraries at their original relative
locations. Use `.exe` on Windows. The installer copies plain files and
directories and records the installed contents. Keep the source bundle
protected during the copy. Existing services cannot be adopted through this
command.

```text
python -B -m craft_app.installer install-component --root PRIVATE_ROOT --component qdrant --package APPROVED_BUNDLE
```

Use `ollama` in place of `qdrant` for Ollama. The command provisions an
installer-managed directory without starting the program. The program and
its writable data have separate locations under `managed-qdrant` or
`managed-ollama` in the installation root. Use the vendor's foreground
command and dedicate the instance to this installation. Run it from the
component's `data` directory and configure all writable storage there.
Use loopback bindings and free ports. For Qdrant, configure local storage
and snapshots paths in this directory, choose free HTTP and gRPC ports,
and disable distributed and external storage. For Ollama, set `OLLAMA_HOST`
to an available loopback address, set `OLLAMA_MODELS` and the process's home
and temporary paths within the data directory, and use `OLLAMA_NO_CLOUD=1`
with `ollama serve`. Apply these settings only to the foreground instance.
Keep operating-system registrations and shared storage out of this layout.
See the [Qdrant configuration guide](https://qdrant.tech/documentation/ops-configuration/configuration/)
and the [Ollama local FAQ](https://docs.ollama.com/faq).

Stop the foreground instance and its dependent clients before removing its
program or data. See the [component removal procedure](UNINSTALL.md#review-services-and-data-separately).

## Configure a working portal

Use a fresh private root and omit `--probe`. Follow the
[portal prerequisites](PILOT.md#start-the-configured-portal) for the existing
catalog, permissions, source, model and session. Set `CRAFT_DB_ID` and
`CRAFT_AUTH_DB_ID` from the [verified SQL stores](SEARCH.md#open-the-verified-databases-at-runtime).
Supply settings through a trusted launcher for the foreground supervisor and each offline operation
that starts a worker. Live switches use the supervisor's environment. Stop
and start it with a new environment to change those settings. Keep secrets
out of arguments, network plans, manifests, diagnostics and source control.

Use a full UTF-8 plan up to 64 KiB. Each service needs a unique name, a
specific IP and an integer TCP port from 1 to 65535. Wildcards are rejected.
The portal's port is independent of the SQL target. A schema 0 file with
top-level `bind` and `port` migrates to a single portal service in schema 1,
retaining explicitly supplied modules, URL and proxy. Unknown settings are
rejected. An update without a configuration preserves the current plan.

- Use `"modules": ["knowledge"]` only with its approved wheel and
  [operator settings](KNOWLEDGE.md). Archive is available as an optional wheel
  and has no portal runtime. Neither a library nor a standard input/output
  session needs its own TCP port.
- For [direct HTTPS](PILOT.md#optional-direct-https), optionally run
  `python -B -m craft_app.local_tls portal-private` from a private working
  directory with the matching application and Shared dependencies installed.
  Pass the resulting `portal-private/network.json` to `--config`. Alternatively
  provide your own certificate and key. Use absolute paths outside all slots.
  Keep prior files available for rollback. The supervisor connects to the
  bound address and checks TLS against the configured name and certificate.
  Verify trust separately on client devices. Status shows `tls` for direct TLS.
- Review [the LAN HTTP warning](PILOT.md#explicit-lan-http) before selecting
  `lan_http_acknowledged`. The `lan_http` status field indicates this choice.
  A setup error never opts you into cleartext.
- Follow the [HTTPS intermediary rules](PILOT.md#optional-https-intermediary)
  before setting both `external_url` and `trusted_proxy`. Check the actual
  direct peer and isolation. Add `--confirm-proxy` to install, configure,
  update with a supplied plan or rollback when the selected plan uses a
  proxy. This flag records an operator decision. A health check cannot
  establish ownership of a peer IP or validate the external route.
- Run the installer in the portal's target network. Use `"network": "host"`
  or omit it there. In a separate host plan other services may specify
  named private networks and optional host-loopback publications. For
  example, a private worker could declare `"network": "workers"` and
  `"publish": {"bind": "127.0.0.1", "port": 8282}`. These entries are
  checked for conflicts without holding any ports. The installer starts only the portal.
  It cannot probe another namespace's internal bindings. Check each namespace,
  actual published ports and network isolation separately in mixed deployments.

## Update and recover

Pause incoming work before switching. Expect a service interruption.
A supervised SQL portal can check readiness while its enrolled catalog is
sealed for maintenance. Startup verifies the configured session and the
recorded catalog and authority state without issuing a search. Requests
remain subject to the gate. The open-gate startup still checks exact search.
Use this sealed startup only for the base portal without Knowledge enabled.

The supervisor closes its own worker's input, waits for shutdown and can
terminate that child if it fails to exit. It never signals a process by
looking up the owner of a port. Use a separate deployment procedure for
changes that require a data migration or a different supervisor contract.

```text
python -B -m craft_app.installer export --root PRIVATE_ROOT --config saved.json
python -B -m craft_app.installer update --root PRIVATE_ROOT --wheelhouse NEXT_WHEELS --manifest next.json
python -B -m craft_app.installer configure --root PRIVATE_ROOT --config replacement.json
python -B -m craft_app.installer rollback --root PRIVATE_ROOT
```

Each successful update or configuration change retains its immediate
predecessor. Rollback swaps that pair after validation. In this example
rollback undoes the configuration change. To revert a package update, roll
back before making another change. Pass `--config` to update when replacing
packages and configuration together. Restart retains the generation.
If a different validator would change a saved value, restart, rollback and
update without a plan refuse the change. Review the differences and use
configure or update with an explicit `--config` file.

While serving, the controller sends a generation-bound request through the
private directory. When the portal address or port changes, the controller
checks the candidate's host bindings before stopping the worker. When the
portal retains its endpoint, its own listener is still in use, so checks
of other host ports and publications wait until shutdown. In both cases
the installer checks all host bindings after shutdown. The candidate
must still bind and pass health checks.
If it fails after shutdown, the supervisor attempts to restart the last
confirmed worker. If that also fails, inspect the saved configuration and
resolve the conflict before using `serve`. With no supervisor, installation,
update, configuration and rollback run the same startup checks and leave
the service stopped. Use `status` to inspect the generation and probe a live
worker. A failed operation requires checking the result before retrying.

If interrupted, check the supervisor, then run `status` before any retry.
Kernel locks release when their owner exits. An abandoned request cannot
start a new supervisor. Cleanup uses the recorded transaction and ownership
markers. A missing or inconsistent confirmation blocks activation. Preserve
both slots and consult the independently approved inventory and protected
configuration export. If commands are blocked by damaged state, interrupt
the foreground supervisor with Ctrl+C to stop its own worker. Never edit
the records to force acceptance. The local
generation digest detects mismatches, not replacement of all records together.

Export writes a new configuration file without overwriting an existing file.
Treat it as private plaintext and use an access-controlled destination.
To restore on another target, run `install` with that file as `--config`, a
new root and approved wheels for the new target. Recheck the addresses and
proxy trust first. Recover application data and permissions separately using
the [recovery guide](RECOVERY.md). Never copy a virtual environment across hosts.

## Remove the portal

Use the [uninstallation guide](UNINSTALL.md) to review installer-owned files,
remove the portal bundle or the entire dedicated root, and resume after an interruption.

## Verify the target

From the checkout root with `src` on the Python import path, run
`python -B -m unittest discover -s tests -p test_installer.py` and
`python -B -m unittest discover -s tests -p test_installer_preflight.py`.
Run `python -B -m unittest discover -s tests -p test_installer_uninstall.py`
for the isolated removal, remnant scan and restart cases.
For the offline package cycle, set `CRAFT_TEST_WHEELHOUSE` and `CRAFT_TEST_MANIFEST` to the
approved inputs and run
`python -B -m unittest discover -s tests -p test_installer_packages.py`.
This second test skips when both inputs are absent. It creates private
temporary installations, checks a real loopback worker, conflicts, live
update, rollback and restoration, then closes the worker and removes
the installations. Record results for Windows and Linux separately.
With the same two variables, run
`python -B -m unittest discover -s tests -p test_installer_recovery.py`
to verify that a failing synthetic replacement releases the listener and
the previous portal returns at its original endpoint.
Check the configured portal, denied access and actual recovery with the
intended dependencies before authorizing use.
