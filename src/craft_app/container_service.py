"""Provision and remove dedicated optional CRAFT container services."""

import argparse
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
from tempfile import NamedTemporaryFile
from urllib.parse import urlsplit
from uuid import uuid4

from ._installer_packages import InstallationError
from ._installer_uninstall import (
    _LIMIT, _delete, _lock_snapshot, _mounts, _record, _root_path,
    _snapshot, _tree, _verify_runner, digest,
)
from .installer import _lock, _Parser


SERVICES = {"qdrant": ("/qdrant/storage", 6333, "collections"),
            "ollama": ("/root/.ollama", 11434, "models")}
PROTECTED = ("EXISTING", "EXTERNAL", "DISABLED")
ENGINES = ("docker", "podman")
RECEIPT = "container-service.json"
LOCK = "control.lock"
PROFILE = "container-connections.json"
CLAIM = "org.craft.optional-instance"
PROTECT = "org.craft.protected"
ID = re.compile(r"(?:sha256:)?[0-9a-f]{64}")
INSTANCE = re.compile(r"craft-opt-[0-9a-f]{32}")
CONTAINER_FORMAT = (
    '{"id":{{json .ID}},"name":{{json .Name}},"image":{{json .Image}},'
    '"created":{{json .Created}},"labels":{{json .Config.Labels}},'
    '"state":{{json .State.Status}},"mounts":{{json .Mounts}},'
    '"ports":{{json .HostConfig.PortBindings}},"network":{{json .HostConfig.NetworkMode}},'
    '"restart":{{json .HostConfig.RestartPolicy}}}'
)


def require(condition, message):
    if not condition:
        raise InstallationError(message)


def _reason(error):
    if isinstance(error, InstallationError):
        return str(error)
    return "Container operation unavailable. Check runtime, control files and permissions."


class Engine:
    def __init__(self, kind):
        require(kind in ENGINES, "Unknown container runtime.")
        self.kind = kind
        self.executable = shutil.which(kind)
        require(self.executable and Path(self.executable).is_absolute(), "Container client unavailable.")

    def call(self, *args):
        try:
            result = subprocess.run(
                [self.executable, *args], capture_output=True, encoding="utf-8",
                errors="strict", timeout=60, stdin=subprocess.DEVNULL,
            )
        except (OSError, UnicodeError, subprocess.TimeoutExpired):
            raise InstallationError("Container runtime unavailable. Scan again before retrying.") from None
        stage = " ".join(args[:2]) if args[0] in ("container", "image", "volume", "context", "system") else args[0]
        require(result.returncode == 0, f"Container runtime refused {stage}. Scan again before retrying.")
        return result.stdout.strip()

    def binding(self):
        if self.kind == "docker":
            context = self.call("context", "show")
            endpoint = json.loads(self.call("context", "inspect", "--format", '{{json .Endpoints.docker.Host}}', context))
            if not os.environ.get("DOCKER_CONTEXT"):
                endpoint = os.environ.get("DOCKER_HOST") or endpoint
            require(urlsplit(endpoint).scheme in ("unix", "npipe"), "Select a local Docker socket.")
            instance = self.call("info", "--format", "{{.ID}}")
            require(instance and instance != "<no value>", "Docker engine identity unavailable.")
        else:
            context = os.environ.get("CONTAINER_CONNECTION")
            endpoint = os.environ.get("CONTAINER_HOST")
            if not endpoint:
                listing = json.loads(self.call("system", "connection", "list", "--format", "json")) or []
                selected = [item["URI"] for item in listing
                            if (item.get("Name") == context if context else item.get("Default"))]
                require(len(selected) <= 1 and (selected or (os.name != "nt" and not context)),
                        "Select a local Podman connection.")
                endpoint = selected[0] if selected else ""
            route_url = urlsplit(endpoint)
            require(not endpoint or route_url.scheme == "unix" or
                    (route_url.scheme == "ssh" and route_url.hostname in ("localhost", "127.0.0.1", "::1")),
                    "Select a local Podman socket or loopback machine connection.")
            instance = self.call("info", "--format",
                                 "{{json .Host.Hostname}} {{json .Store.GraphRoot}} {{.Host.ServiceIsRemote}}")
            require(instance and "<no value>" not in instance, "Podman store identity unavailable.")
        route = {key: os.environ.get(key) for key in
                 ("DOCKER_HOST", "DOCKER_CONTEXT", "DOCKER_CONFIG", "CONTAINER_HOST",
                  "CONTAINERS_CONF", "CONTAINERS_STORAGE_CONF", "XDG_RUNTIME_DIR")}
        return digest([self.kind, self.executable, context, endpoint, instance, route])

    def containers(self):
        ids = self.call("ps", "--all", "--quiet", "--no-trunc").splitlines()
        require(all(ID.fullmatch(item) for item in ids), "Container inventory is ambiguous.")
        if not ids:
            return []
        fields = CONTAINER_FORMAT if self.kind == "podman" else CONTAINER_FORMAT.replace(".ID", ".Id")
        rows = []
        for offset in range(0, len(ids), 128):
            output = self.call("container", "inspect", "--format", fields, *ids[offset:offset + 128])
            rows.extend(json.loads(line) for line in output.splitlines())
        require(sorted(row["id"] for row in rows) == sorted(ids), "Container inventory changed. Scan again.")
        return rows

    def volumes(self, claim=None):
        options = ("--filter", f"label={CLAIM}={claim}") if claim else ()
        return self.call("volume", "ls", "--quiet", *options).splitlines()

    def volume(self, name):
        fields = (
            '{"name":{{json .Name}},"created":{{json .CreatedAt}},"driver":{{json .Driver}},'
            '"options":{{json .Options}},"labels":{{json .Labels}},"path":{{json .Mountpoint}}}'
        )
        return json.loads(self.call("volume", "inspect", "--format", fields, name))

    def image(self, name):
        fields = '{"id":{{json .ID}},"volumes":{{json .Config.Volumes}}}'
        return json.loads(self.call("image", "inspect", "--format", fields, name))


def _replace_record(path, value, expected=None, staging=None):
    # The operator keeps this directory exclusive. Check the original file
    # again after preparing the replacement, preserving unrelated profile keys.
    pending = None
    staging = staging or path.parent
    content = json.dumps(value, sort_keys=True).encode("ascii") + b"\n"
    require(len(content) <= _LIMIT, "Ownership record exceeds the supported size.")
    try:
        with NamedTemporaryFile(dir=staging, prefix=".craft-optional-", delete=False) as stream:
            pending = Path(stream.name)
            stream.write(content)
            stream.flush()
            os.fsync(stream.fileno())
        if expected is not None:
            require(_snapshot(path, _mounts()) == expected, "A local control file changed. Rescan.")
        os.replace(pending, path)
        if os.name == "posix":
            for directory in dict.fromkeys((path.parent, staging)):
                fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
                try:
                    os.fsync(fd)
                finally:
                    os.close(fd)
    finally:
        if pending is not None:
            pending.unlink(missing_ok=True)


def _root_id(root):
    value = _snapshot(root, _mounts())
    require(value[0] == "directory" and
            (os.name != "posix" or (value[3] & 0o077 == 0 and value[4] == os.geteuid())),
            "Use a plain private directory owned by the operator.")
    return value


def _read_receipt(root):
    record = _record(root / RECEIPT)
    require(record.get("schema") == 1 and record.get("root") == _root_id(root)
            and INSTANCE.fullmatch(record.get("instance", "")) and record.get("service") in SERVICES
            and record.get("mode") in ("MANAGED", *PROTECTED), "Ownership receipt is missing or incompatible.")
    return record


def _save(root, record):
    path = root / RECEIPT
    _replace_record(path, record, _snapshot(path, _mounts()) if path.exists() else None)


def _bound(record):
    engine = Engine(record["engine"])
    require(engine.binding() == record["binding"], "Container context or store changed. Select the original runtime.")
    return engine


def _profile(root, component):
    path = root.parent / PROFILE
    snapshot = _snapshot(path, _mounts())
    document = _record(path, limit=65536)
    keys = {"mode", "port"}
    require(document.get("schema") == 1 and set(document) <= {"schema", *SERVICES}
            and isinstance(document.get(component), dict), "Optional connection profile is incompatible.")
    for service in SERVICES.keys() & document.keys():
        section = document[service]
        require(isinstance(section, dict) and set(section) == keys
                and section["mode"] in ("MANAGED", *PROTECTED)
                and type(section["port"]) is int and 0 <= section["port"] <= 65535,
                "Optional connection profile is incompatible.")
    require(_snapshot(path, _mounts()) == snapshot, "Optional connection profile changed. Rescan.")
    return path, snapshot, document


def _settings(root, record, restore=False):
    change = record.get("settings")
    if not change:
        return {}
    path, snapshot, document = _profile(root, record["service"])
    require(change["path"] == str(path), "Connection profile path changed.")
    section = document[record["service"]]
    states = {}
    for key, before in change["before"].items():
        after = change["after"][key]
        if section[key] == before:
            states[key] = "restored"
        elif section[key] == after:
            states[key] = "restorable"
            if restore:
                section[key] = before
        else:
            states[key] = "conflict"
    if restore and "restorable" in states.values():
        _replace_record(path, document, snapshot, staging=root)
        return _settings(root, record)
    return states


def _storage_path(text):
    require(isinstance(text, str) and text, "Runtime mount source unavailable.")
    source = text.replace("\\", "/")
    translated = re.fullmatch(r"/(?:run/desktop/mnt/host/|host_mnt/|mnt/)([a-zA-Z])(/.*)?", source)
    if translated and os.name == "nt":
        source = translated[1] + ":" + (translated[2] or "/")
    if re.match(r"^[A-Za-z]:/", source):
        source = source.casefold()
    require(source.startswith("/") or re.match(r"^[a-z]:/", source), "Runtime mount source is ambiguous.")
    require(".." not in PurePosixPath(source).parts, "Runtime mount source is ambiguous.")
    return PurePosixPath(source)


def _overlap(left, right):
    a, b = _storage_path(left), _storage_path(right)
    if a.is_relative_to(b) or b.is_relative_to(a):
        return True
    # Resolve links visible to this client as well as comparing daemon paths.
    a, b = Path(left), Path(right)
    if a.is_absolute() and b.is_absolute():
        a, b = a.resolve(), b.resolve()
        return a.is_relative_to(b) or b.is_relative_to(a)
    return False


def _owned(labels, name):
    return (labels or {}).get(CLAIM) == name and PROTECT not in (labels or {})


def _container_evidence(row):
    return digest({key: value for key, value in row.items() if key != "state"})


def _runtime(root, record, engine):
    name = record["instance"]
    containers = engine.containers()
    matches = [row for row in containers if row["name"].lstrip("/") == name
               or (row["labels"] or {}).get(CLAIM) == name or row["id"] == record.get("container")]
    require(len(matches) <= 1, "Ambiguous container ownership. Inspect the runtime inventory.")
    service = matches[0] if matches else None
    if service:
        require(service["name"].lstrip("/") == name and _owned(service["labels"], name)
                and service["id"] == record.get("container")
                and _container_evidence(service) == record.get("container_evidence"),
                "Container identity, binding or protection changed.")

    volume_names = engine.volumes()
    volume = None
    volume_name = name + "-data"
    require(set(engine.volumes(name)) <= {volume_name}, "Unrecognized volume with the installation claim.")
    if volume_name in volume_names:
        require(record["storage"] == "volume", "Unexpected named volume at the managed address.")
        volume = engine.volume(volume_name)
        require(_owned(volume["labels"], name) and digest(volume) == record.get("volume"),
                "Volume identity, binding or protection changed.")
    if service:
        require(record["storage"] != "volume" or volume is not None, "Container data volume is unavailable.")

    source = volume["path"] if volume else str(root / "data") if record["storage"] == "bind" else None
    if service and record["storage"] == "bind":
        mounts = service["mounts"] or []
        require(len(mounts) == 1 and _storage_path(mounts[0]["Source"]) == _storage_path(source),
                "The runtime bind source does not match the owned local directory.")
    consumers = []
    if source:
        for row in containers:
            if service and row["id"] == service["id"]:
                continue
            for mount in row["mounts"] or []:
                if (mount.get("Name") == volume_name or
                        (mount.get("Type") in ("bind", "volume") and _overlap(mount["Source"], source))):
                    consumers.append(row["id"])
                    break
    return service, volume, consumers


def _bind_identity(root, record, mounts):
    try:
        observed = _snapshot(root / "data", mounts)
    except FileNotFoundError:
        return None
    require(observed == record.get("directory"), "Bind directory identity changed.")
    return observed


def _layout(root, record):
    allowed = {RECEIPT, LOCK}
    if record.get("storage") == "bind":
        allowed.add("data")
    require({item.name for item in root.iterdir()} <= allowed,
            "Unknown local remnants. Inspect the dedicated root.")
    if (root / LOCK).exists():
        require(_lock_snapshot(root / LOCK) == record["lock"], "Container control lock changed.")
    else:
        require(record.get("finalizing"), "Container control lock is missing.")


def _provision(root, args, record):
    engine = _bound(record)
    name = record["instance"]
    target, port, _ = SERVICES[record["service"]]
    image = engine.image(args.image)
    require(ID.fullmatch(image["id"]) and set(image["volumes"] or {}) <= {target},
            "Use an approved local image without additional declared data mounts.")
    require(not any(row["name"].lstrip("/") == name or (row["labels"] or {}).get(CLAIM) == name
                    for row in engine.containers()) and name + "-data" not in engine.volumes(),
            "A resource already exists at the fresh managed address.")
    if args.storage == "volume":
        source = name + "-data"
        engine.call("volume", "create", "--driver", "local", "--label", f"{CLAIM}={name}", source)
        volume = engine.volume(source)
        require(_owned(volume["labels"], name) and volume["driver"] == "local" and not volume["options"]
                and volume["created"] and volume["name"] == source, "Created volume could not be verified.")
        record["volume"] = digest(volume)
    else:
        path = root / "data"
        path.mkdir(mode=0o700)
        record["directory"] = _snapshot(path, _mounts())
        source = str(path)
        require(not any(char in source for char in ',\r\n"'), "Bind path contains unsupported characters.")
    _save(root, record)
    options = ["--network", "none"]
    if args.publish_loopback:
        options = ["--network", "bridge", "--publish", f"127.0.0.1:{args.publish_loopback}:{port}"]
    mount = f"type={args.storage},source={source},target={target}"
    if args.storage == "volume" and engine.kind == "docker":
        mount += ",volume-nocopy"
    container_id = engine.call(
        "create", "--pull=never", "--name", name, "--label", f"{CLAIM}={name}",
        "--restart=no", "--security-opt=no-new-privileges", *options, "--mount", mount, image["id"],
    )
    require(ID.fullmatch(container_id), "Created container identity unavailable.")
    rows = [row for row in engine.containers() if row["id"] == container_id]
    require(len(rows) == 1, "Created container could not be verified.")
    row = rows[0]
    mounts = row["mounts"] or []
    require(row["name"].lstrip("/") == name and _owned(row["labels"], name)
            and row["image"].removeprefix("sha256:") == image["id"].removeprefix("sha256:")
            and len(mounts) == 1 and mounts[0]["Type"] == args.storage and mounts[0]["Destination"] == target
            and (mounts[0].get("Name") == source if args.storage == "volume" else
                 _storage_path(mounts[0]["Source"]) == _storage_path(source)),
            "Created container has an unexpected binding.")
    record["container"] = container_id
    record["container_evidence"] = _container_evidence(row)
    _save(root, record)
    if args.configure_connection:
        path, snapshot, document = _profile(root, record["service"])
        after = {"mode": "MANAGED", "port": args.publish_loopback}
        record["settings"] = {"path": str(path), "before": document[record["service"]], "after": after}
        _save(root, record)
        document[record["service"]] = after
        _replace_record(path, document, snapshot, staging=root)
    record.pop("provisioning")
    _save(root, record)


def _create(root, args):
    _verify_runner(root)
    record = {"schema": 1, "instance": "craft-opt-" + uuid4().hex,
              "mode": args.mode, "service": args.service}
    if args.mode == "MANAGED":
        require(args.engine and args.image and args.storage and re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9:./@_-]*",
                                                                          args.image),
                "Choose a runtime, approved local image and storage.")
        require(bool(args.publish_loopback) or not args.configure_connection,
                "A local connection profile requires an explicit loopback port.")
        if args.configure_connection:
            _profile(root, args.service)
        record.update(engine=args.engine, binding=Engine(args.engine).binding(),
                      storage=args.storage, provisioning=True)
    else:
        require(not any((args.engine, args.image, args.storage, args.publish_loopback, args.configure_connection)),
                "Protected modes record only a local declaration.")
    root.mkdir(mode=0o700)
    record["root"] = _root_id(root)
    os.close(os.open(root / LOCK, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    record["lock"] = _lock_snapshot(root / LOCK)
    with _lock(root / LOCK, existing=True):
        _save(root, record)
        if args.mode == "MANAGED":
            _provision(root, args, record)
    return {"status": "configured", "instance": record["instance"], "mode": args.mode}


def _observe(root, record, engine, *, inventory_bind=False):
    _layout(root, record)
    row, volume, consumers = _runtime(root, record, engine) if engine else (None, None, [])
    entries = {}
    directory = None
    if record.get("storage") == "bind":
        mounts = _mounts()
        directory = _bind_identity(root, record, mounts)
        require(not row or directory is not None, "Container data directory is unavailable.")
        if directory and inventory_bind:
            entries = _tree(root, root / "data", mounts)
            require(all(value[0] != "link" for value in entries.values()), "Bind data contains a link.")
            require(not any(PurePosixPath(name).name.casefold() == ".craft-protected" for name in entries),
                    "Bind data contains a protected path marker.")
    return {"container": row, "volume": volume, "directory": directory, "consumers": consumers,
            "files": entries, "settings": _settings(root, record)}


def _summary(record, current):
    present = bool(current["volume"] or current["directory"])
    return {"instance": record["instance"], "mode": record["mode"], "service": record["service"],
            "engine": record.get("engine"), "storage": record.get("storage"),
            "container": current["container"]["state"] if current["container"] else "absent",
            "data": SERVICES[record["service"]][2], "data_present": present,
            "other_consumers": len(current["consumers"]), "settings": current["settings"],
            "retained": ["images", "networks", "independent services and their data"]}


def _plan(root, record, engine, args):
    scope = {"service": args.remove_service, "data": args.data, "settings": args.restore_settings}
    require(any(scope.values()), "Choose --service, --data or --restore-settings.")
    require(record["mode"] == "MANAGED" or not (args.data or args.restore_settings),
            "A protected declaration has no managed data or settings.")
    current = _observe(root, record, engine, inventory_bind=args.data)
    _eligible(current, scope)
    return {"scope": scope, "observed": _evidence(current), "receipt": digest(record)}, current


def _evidence(current):
    return {key: digest(value) if key in ("container", "volume") and value else value
            for key, value in current.items() if key != "consumers"}


def _eligible(current, scope):
    require(not current["consumers"] or not (scope["data"] or scope["service"]),
            "Another container uses the dedicated data. Detach it and obtain a fresh preview.")
    row = current["container"]
    if row and (scope["service"] or scope["data"]):
        require(scope["service"] and row["state"] in ("created", "configured", "exited", "stopped"),
                "Stop the dedicated container and include --service before removing its data.")


def _recheck(root, record, engine, plan):
    scope, old = plan["scope"], plan["observed"]
    if engine:
        require(engine.binding() == record["binding"], "Container context or store changed.")
    now = _observe(root, record, engine, inventory_bind=scope["data"])
    _eligible(now, scope)
    evidence = _evidence(now)
    started = record.get("started", [])
    for key in ("container", "volume", "directory"):
        step = "service" if key == "container" else "data"
        require(evidence[key] == old[key] or (evidence[key] is None and step in started),
                "Runtime inventory changed after confirmation.")
    valid_files = (all(old["files"].get(key) == value for key, value in now["files"].items())
                   if "data" in started else now["files"] == old["files"])
    require(valid_files,
            "Local data changed after confirmation.")
    return now


def _begin_step(root, record, step):
    started = record.setdefault("started", [])
    if step not in started:
        started.append(step)
        _save(root, record)


def _apply(root, record, engine, plan):
    scope = plan["scope"]
    now = _recheck(root, record, engine, plan)
    if scope["service"] and now["container"]:
        _begin_step(root, record, "service")
        engine.call("container", "rm", now["container"]["id"])
        now = _recheck(root, record, engine, plan)
    if scope["data"] and now["volume"]:
        _begin_step(root, record, "data")
        engine.call("volume", "rm", record["instance"] + "-data")
    if scope["data"] and now["files"]:
        _begin_step(root, record, "data")
        files = now["files"]
        for name in sorted(files, key=lambda value: value.count("/"), reverse=True):
            path = root / name
            require(not any(item.is_relative_to(root) and path.is_relative_to(item) for item in _mounts()),
                    "A mount appeared during bind data removal.")
            _delete(root, path, files[name], record["root"], files)
    if scope["settings"]:
        _settings(root, record, restore=True)
    now = _recheck(root, record, engine, plan)
    require(not (scope["service"] and now["container"]) and
            not (scope["data"] and (now["volume"] or now["directory"])),
            "Confirmed resources remain. Inspect and resume.")
    summary = _summary(record, now)
    if scope["settings"] and any(state != "restored" for state in now["settings"].values()):
        return dict(summary, status="blocked", complete=False,
                    next="Review changed connection settings and resume when the conflict is resolved.")
    if not now["container"] and not summary["data_present"] and set(now["settings"].values()) <= {"restored"}:
        record["finalizing"] = True
        status = "removed"
    else:
        status = "software-removed-data-retained" if not now["container"] and summary["data_present"] else "partial"
    if not record.get("finalizing"):
        record.pop("removal")
        record.pop("started", None)
    _save(root, record)
    return dict(summary, status=status, complete=True)


def _finish(root, record):
    _layout(root, record)
    require({item.name for item in root.iterdir()} <= {RECEIPT, LOCK}, "Unknown local remnants remain.")
    mounts = _mounts()
    receipt = root / RECEIPT
    snapshot = _snapshot(receipt, mounts)
    require(_read_receipt(root) == record, "Ownership receipt changed during finalization.")
    lock = root / LOCK
    if lock.exists():
        _delete(root, lock, record["lock"], record["root"], {})
    _delete(root, receipt, snapshot, record["root"], {})
    try:
        _delete(root, root, record["root"], record["root"], {})
    except OSError:
        if _root_id(root) == record["root"]:
            _save(root, record)
        raise
    require(not os.path.lexists(root), "Dedicated control directory is still present.")


def _scan(root, args):
    try:
        record = _read_receipt(root)
    except (OSError, ValueError, InstallationError):
        result = {"status": "inventory", "complete": False,
                  "local": "unverified" if os.path.lexists(root) else "absent", "runtime": "unverified"}
        if args.engine and args.instance:
            try:
                engine = Engine(args.engine)
                engine.binding()
                result["unverified_matches"] = {
                    "containers": sum(row["name"].lstrip("/") == args.instance or
                                      (row["labels"] or {}).get(CLAIM) == args.instance
                                      for row in engine.containers()),
                    "volumes": len(set(engine.volumes(args.instance)) |
                                   ({args.instance + "-data"} & set(engine.volumes()))),
                }
                result["runtime"] = "searched-by-instance"
            except (OSError, ValueError, InstallationError) as exc:
                result["runtime"] = "unavailable"
                result["reason"] = _reason(exc)
        return result
    require(not args.engine and not args.instance, "The receipt already binds the runtime and instance.")
    try:
        engine = _bound(record) if record["mode"] == "MANAGED" else None
        now = _observe(root, record, engine, inventory_bind=record.get("storage") == "bind")
    except (InstallationError, OSError, ValueError, KeyError) as exc:
        return {"status": "inventory", "complete": False, "instance": record["instance"],
                "reason": _reason(exc)}
    return dict(_summary(record, now), status="inventory", pending=bool(record.get("removal")),
                complete=not record.get("provisioning", False)
                and "conflict" not in now["settings"].values())


def execute(args):
    root = _root_path(args.root)
    if args.action == "create":
        return _create(root, args)
    if args.action == "scan":
        return _scan(root, args)
    if not os.path.lexists(root) and args.action == "remove" and args.resume:
        return {"status": "local-receipt-absent", "complete": False}
    record = _read_receipt(root)
    _layout(root, record)
    _verify_runner(root)
    if args.action == "remove":
        require(not args.resume or not (args.remove_service or args.data or args.restore_settings or args.confirm),
                "Resume uses only the previously confirmed selection.")
        require(args.resume == bool(record.get("removal")),
                "Scan the receipt and use --resume only for an interrupted confirmed removal.")
        require(not (args.confirm or args.resume) or args.confirm_exclusive_use,
                "Confirm exclusive control of the selected resources and stop independent consumers.")
    if record.get("finalizing") and not os.path.lexists(root / LOCK):
        require(args.action == "remove" and args.resume, "Resume finalization with explicit confirmation.")
        result = _apply(root, record, _bound(record) if record["mode"] == "MANAGED" else None, record["removal"])
        if result["status"] == "removed":
            _finish(root, record)
        return result
    with _lock(root / LOCK, existing=True):
        record = _read_receipt(root)
        _layout(root, record)
        engine = _bound(record) if record["mode"] == "MANAGED" else None
        if args.action in ("start", "stop"):
            require(engine and not record.get("removal") and not record.get("provisioning"),
                    "Only a verified managed container with no pending operation can be started or stopped.")
            now = _observe(root, record, engine)
            require(now["container"] and not now["consumers"], "Container unavailable or storage in use.")
            if args.action == "stop":
                require(args.confirm_exclusive_use, "Stop incoming work and confirm exclusive use before stopping.")
            require(engine.binding() == record["binding"], "Container context or store changed.")
            engine.call("container", args.action, now["container"]["id"])
            return _summary(record, _observe(root, record, engine))
        require(args.resume == bool(record.get("removal")), "Removal state changed. Scan again.")
        if args.resume:
            plan = record["removal"]
        else:
            plan, now = _plan(root, record, engine, args)
            token = digest(plan)
            if not args.confirm:
                return dict(_summary(record, now), status="preview", selection=plan["scope"], confirmation=token)
            require(token == args.confirm, "Selection changed. Obtain and review a fresh preview.")
            record["removal"] = plan
            _save(root, record)
        result = _apply(root, record, engine, plan)
    if result["status"] == "removed":
        _finish(root, record)
    return result


def _port(value):
    port = int(value)
    if not 1024 <= port <= 65535:
        raise argparse.ArgumentTypeError("Use a non-privileged TCP port.")
    return port


def main(argv=None):
    parser = _Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for action in ("create", "start", "stop", "scan", "remove"):
        command = commands.add_parser(action, allow_abbrev=False)
        command.add_argument("--root", type=Path, required=True)
        if action in ("create", "scan"):
            command.add_argument("--engine", choices=ENGINES)
        if action == "create":
            command.add_argument("--service", choices=SERVICES, required=True)
            command.add_argument("--mode", choices=("MANAGED", *PROTECTED), required=True)
            command.add_argument("--image", help="approved local image reference")
            command.add_argument("--storage", choices=("volume", "bind"))
            command.add_argument("--publish-loopback", type=_port)
            command.add_argument("--configure-connection", action="store_true")
        if action == "scan":
            command.add_argument("--instance", metavar="INSTANCE")
        if action == "remove":
            command.add_argument("--service", dest="remove_service", action="store_true")
            command.add_argument("--data", action="store_true")
            command.add_argument("--restore-settings", action="store_true")
            command.add_argument("--confirm")
            command.add_argument("--resume", action="store_true")
        if action in ("stop", "remove"):
            command.add_argument("--confirm-exclusive-use", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.action == "scan":
            require(bool(args.engine) == bool(args.instance) and
                    (not args.instance or INSTANCE.fullmatch(args.instance)),
                    "A recovery query needs both an engine and the original managed instance identifier.")
        result = execute(args)
        print(json.dumps(result, sort_keys=True))
        return int(result.get("complete") is False)
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(json.dumps({"status": "blocked", "complete": False, "reason": _reason(exc)}))
        return 1


if __name__ == "__main__":
    sys.exit(main())
