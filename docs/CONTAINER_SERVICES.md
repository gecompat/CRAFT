# Manage dedicated optional container services

The container CLI creates a fresh Qdrant or Ollama container with Docker or
Podman. Each instance has its own private control directory and persistent
storage. To use it, run the commands below from the approved checkout's
`src` directory with Python 3.10 or later. Use a Python interpreter outside
the instance directory. Keep that directory and its parent under exclusive
operator control. On Windows, check inherited access permissions.

## Provision and start an instance

Select your local Docker socket or local Podman socket or machine connection.
Use the same runtime context and operator account throughout the lifecycle.
Have an approved image in that store. The create command resolves it to its
image ID and prevents a pull. Use a new directory for `INSTANCE_ROOT` whose
parent already exists. The image must support the selected service's standard
data path and may not declare additional image volumes.

```text
python -B -m craft_app.container_service create --root INSTANCE_ROOT --service qdrant --mode MANAGED --engine docker --image APPROVED_LOCAL_IMAGE --storage volume
python -B -m craft_app.container_service start --root INSTANCE_ROOT
python -B -m craft_app.container_service scan --root INSTANCE_ROOT
```

Use `--storage bind` to create a dedicated `data` directory below the
instance root. The local runtime must expose that exact directory to the
container. Supported Windows drive paths include the corresponding Docker
Desktop, Podman machine and WSL drive mount forms. Choose a named volume if
the runtime cannot verify the bind source. Use `--engine podman` for Podman
and `--service ollama` for Ollama. The CLI creates a stopped container.
The scan shows its state. Confirm service readiness with the approved image's
health procedure before sending requests.

The default container has no network and no published port. To reach the
service from the local host, add `--publish-loopback 16333` at creation.
This opts into the runtime's bridge and publishes TCP on IPv4 loopback only.
Use a free non-privileged host port. Keep the approved image, runtime and
local access controls current.

For an existing, external or disabled optional service, create a local
declaration using `--mode EXISTING`, `--mode EXTERNAL` or `--mode DISABLED`.
Supply only the root, component and mode. The declaration can be removed with
`--service`. Its lifecycle makes no container runtime queries. Independent
consumers keep their existing services and data.

## Stop and remove an instance

Stop incoming work and close independent clients before requesting a stop.
Keep the runtime context, the local profile and the affected resources
exclusive through confirmation and execution. This includes other engines,
host processes, operator sessions and launchers that could attach or open the
storage. The CLI checks mounts from both running and stopped containers in the
bound engine store. The operator verifies consumers outside that inventory.

```text
python -B -m craft_app.container_service stop --root INSTANCE_ROOT --confirm-exclusive-use
python -B -m craft_app.container_service remove --root INSTANCE_ROOT --service
python -B -m craft_app.container_service remove --root INSTANCE_ROOT --service --confirm PREVIEW_TOKEN --confirm-exclusive-use
```

Replace `PREVIEW_TOKEN` with the reviewed preview's `confirmation` value.
`--service` selects the local declaration or deliberately provisioned
container. `--data` separately selects the instance's storage. Include it in
both commands to erase Qdrant collections or Ollama models. With `--service`
alone, the CLI reports `software-removed-data-retained` if data remains.
Use `--data` alone in a new preview to remove that retained storage later.

For bind data, the preview binds file identities and contents to the
confirmation. Links, mount points, hard links and a `.craft-protected` marker
inside the data directory block data erasure. Named volume confirmation binds
the local volume driver, name, creation record, mount address and owner
label. Keep the volume closed to all writes during confirmation and removal.
Both storage types require a verified ownership receipt and current mount
inventory. The container and volume removal operations use the runtime's
regular, non-forced removal commands. Images and networks remain available
to other services.

### Restore a local connection profile

An operator can opt into changing a pre-existing, private
`container-connections.json` beside `INSTANCE_ROOT`. The file is for local
connection metadata maintained by this CLI. It can contain a record for
each optional service. The standalone container CLI does not change the
portal's live configuration.

```json
{
  "schema": 1,
  "qdrant": {"mode": "EXISTING", "port": 6333},
  "ollama": {"mode": "DISABLED", "port": 0}
}
```

Pair `--configure-connection` with `--publish-loopback` at creation. The
receipt stores the prior and applied values for that component. Include
`--restore-settings` in the preview and confirmation to restore the prior
values. Each field is checked independently. A later change is preserved
and reported as a conflict. The removal remains pending until the conflict
is resolved. Keep the profile under the same exclusive directory control
when restoring it.

## Inspect and resume without the portal

```text
python -B -m craft_app.container_service scan --root INSTANCE_ROOT
python -B -m craft_app.container_service remove --root INSTANCE_ROOT --resume --confirm-exclusive-use
```

The scan uses the local receipt and the selected runtime, independent of the
portal and database. It reports retained resources, other container
consumers, profile conflicts and incomplete evidence. Record the instance
identifier shown when creating or scanning an instance. With a missing or
incompatible receipt, use the original identifier and local engine for a
read-only query.

```text
python -B -m craft_app.container_service scan --root INSTANCE_ROOT --engine docker --instance INSTANCE_ID
```

This query lists counts of candidate container and volume remnants.
An outcome with incomplete evidence requires operator review.
A name match or an engine label alone grants no removal authority. For
example, an interruption during resource creation can leave a candidate
without a sealed receipt.

The CLI records the confirmed removal before changing anything and records
the start of destructive steps before issuing them. Resume validates the
same scope, reconciles completed steps and keeps changed or newly occupied
targets for review. A full `removed` result covers the selected instance's
container, data, recorded changes and local control directory. The command
checks the selected engine inventory and confirms that the control
directory is absent. Use the independent scan by instance identifier to
check candidate counts again after removal. The approved bootstrap remains
available outside the instance.

Use [the native uninstall workflow](UNINSTALL.md#remove-the-installation)
for the separately installed portal and portable components.

## Qualify removal with vendor services

The opt-in product tests use approved images already present in the selected
local engine store. From the repository root with `src` on Python's import
path, set `CRAFT_TEST_SERVICE_RUN` to a unique lowercase test identifier and
`CRAFT_TEST_SERVICE_ENGINE` to `docker` or `podman`. Supply approved digest
references in `CRAFT_TEST_SERVICE_QDRANT` or `CRAFT_TEST_SERVICE_OLLAMA`.
When testing Qdrant, also set `CRAFT_TEST_SERVICE_QDRANT_VERSION` to the
version that the service reports. To place all test-instance directories
under a specific temporary parent, set `CRAFT_TEST_SERVICE_TMP`.

```text
python -B -m unittest discover -s tests -p test_container_service_products.py -v
```

The Qdrant test reads a synthetic point from a second isolated process
after container removal, then previews and confirms data erasure separately.
The Ollama test uses two independent clients in the test instance's network
namespace and checks that both can still list the empty model inventory after
the local declarations are removed. Both tests use cached images and private
network namespaces with port publication disabled.

Both tests install the actual native deinstaller modules into a disposable
virtual environment from synthetic fixture wheels. A loopback-only probe
worker stands in for the full portal workload. The installed copy rejects
removal from inside its own installation. The independent bootstrap removes
the installation, and a final scan verifies the absence of the installed
deinstaller and its helpers.

To qualify the installed portal and deinstaller from development wheels,
provide a target-specific, independently checked wheelhouse and matching
manifest as `CRAFT_TEST_SERVICE_WHEELHOUSE` and `CRAFT_TEST_SERVICE_MANIFEST`.
Set both variables along with the local Ollama image and engine variables
above. This check uses the [native installer preflight](INSTALL.md#qualify-wheels-before-installation-or-update)
and installs the supplied wheels offline.

```text
python -B -m unittest discover -s tests -p test_container_service_products.py -k installed_development_wheels -v
```

The check compares installed portal, deinstaller and Shared modules with the
approved wheels. It starts the installed portal with its synthetic loopback
probe and removes the `EXISTING` Ollama declaration while the portal is
serving. It then stops the portal, removes the native installation using the
independent bootstrap and checks that both Ollama clients can still list the
empty model inventory. The end check verifies the installation root is absent
and the portal port is available again. Runtime cleanup checks the run's
container and volume names and ownership labels. The test also reports any
additions or removals in the overall engine inventory and fails on a
difference. Reconcile the reported changes separately.
