"""Inventory and remove resources created by the native portal installer."""

from contextlib import ExitStack, contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import sys

from ._installer_packages import InstallationError


JOURNAL = "uninstall.json"
LOCKS = ("control.lock", "server.lock")
FINAL = (*LOCKS, "installation.json")
COMPONENTS = ("portal", "ollama", "qdrant", "models")
DATA = ("models", "collections", "application-data")
_LIMIT = 64 * 1024 * 1024
_LINK = stat.FILE_ATTRIBUTE_REPARSE_POINT


def digest(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True).encode("ascii")).hexdigest()


def _kind(info):
    if stat.S_ISLNK(info.st_mode):
        return "link"
    if getattr(info, "st_file_attributes", 0) & _LINK:
        raise InstallationError("Reparse point. Inspect the target without following it.")
    if stat.S_ISDIR(info.st_mode):
        return "directory"
    if stat.S_ISREG(info.st_mode) and info.st_nlink == 1:
        return "file"
    raise InstallationError("Unsupported object or shared hard link. Preserve it for review.")


def _identity(info):
    if not info.st_ino:
        raise InstallationError("Storage does not provide a usable file identity.")
    # Windows path-based stat synthesizes execute bits from extensions.
    mode = info.st_mode & ~0o111 if os.name == "nt" else info.st_mode
    value = [_kind(info), info.st_dev, info.st_ino, mode, info.st_uid]
    if value[0] != "directory":
        value.extend([info.st_size, info.st_mtime_ns])
        # NTFS tunneling can expose different birth times for the path and
        # the handle of the same freshly replaced file.
        if os.name != "nt":
            value.append(info.st_ctime_ns)
    return value


def _root_path(path):
    if ".." in path.parts:
        raise InstallationError("Choose a direct path to the dedicated installation root.")
    root = path.absolute()
    for parent in reversed(root.parents):
        if _kind(parent.lstat()) != "directory":
            raise InstallationError("An ancestor is not a plain directory. Choose a direct path.")
    if root == root.parent:
        raise InstallationError("Choose an installation subdirectory.")
    return root


def _mounts():
    if not sys.platform.startswith("linux"):
        return set()
    with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as stream:
        paths = (line.split()[4] for line in stream)
        return {Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), path))
                for path in paths if path}


def _file(path, info, limit=None, parent_fd=None):
    """Use the inspected file and detect changes while reading its contents."""
    flags = (os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(os.open(path, flags, dir_fd=parent_fd), "rb") as stream:
        if _identity(os.fstat(stream.fileno())) != info:
            raise InstallationError("A file changed during inspection.")
        if limit is None:
            checksum = hashlib.sha256()
            while block := stream.read(1024 * 1024):
                checksum.update(block)
            result = checksum.hexdigest()
        else:
            result = stream.read(limit + 1)
            if len(result) > limit:
                raise InstallationError("Ownership record exceeds the supported size.")
        if _identity(os.fstat(stream.fileno())) != info:
            raise InstallationError("A file changed during inspection.")
    return result


def _snapshot(path, mounts):
    info = _identity(path.lstat())
    if path in mounts or (info[0] == "directory" and os.path.ismount(path)):
        raise InstallationError("A mount point is outside the installer's removal scope.")
    if info[0] == "file":
        return [*info, _file(path, info)]
    if info[0] == "link":
        return [*info, os.readlink(path)]
    return info


def _lock_snapshot(path):
    info = path.lstat()
    evidence = _identity(info)
    if evidence[0] != "file" or info.st_size != 0:
        raise InstallationError("An installer lock is no longer an empty regular file.")
    # Windows prohibits another handle from reading the locked first byte.
    return [*evidence, None]


def _tree(root, start, mounts, omit=()):
    result = {}

    def visit(path):
        evidence = _snapshot(path, mounts)
        result[path.relative_to(root).as_posix()] = evidence
        if evidence[0] == "directory":
            for entry in path.iterdir():
                if path != start or entry.name not in omit:
                    visit(entry)
        if _identity(path.lstat()) != evidence[:len(evidence) - (evidence[0] != "directory")]:
            raise InstallationError("An installation path changed during inspection.")

    visit(start)
    return result


def _record(path, limit=_LIMIT):
    info = _identity(path.lstat())
    if info[0] != "file":
        raise InstallationError("Ownership record is not a private regular file.")

    def unique(items):
        value = dict(items)
        if len(items) != len(value):
            raise InstallationError("Ownership record contains duplicate fields.")
        return value

    value = json.loads(_file(path, info, limit), object_pairs_hook=unique)
    if not isinstance(value, dict):
        raise InstallationError("Invalid ownership record.")
    return value


def new_marker(root, installation):
    """Record the empty-root baseline and identities of both installer locks."""
    for name in LOCKS:
        os.close(os.open(root / name, os.O_CREAT | os.O_EXCL | os.O_RDWR, 0o600))
    return {"craft": installation, "root": _identity(root.lstat()),
            "locks": {name: _identity((root / name).lstat()) for name in LOCKS}}


def seal_slot(root, slot, receipt, write):
    """Capture exactly the artifacts of fresh provisioning before activation."""
    if {entry.name for entry in slot.iterdir()} != {"owner.json", "env", "receipt.json"}:
        raise InstallationError("Unexpected entries in the new slot. Preserve it for review.")
    entries = _tree(root, slot, _mounts(), omit=("receipt.json",))
    if entries.get(f"{slot.name}/env", [None])[0] != "directory":
        raise InstallationError("New slot has no provisioned environment.")
    ownership = {"schema": 1, "entries": entries}
    write(slot / "ownership.json", ownership)
    return dict(receipt, ownership=digest(ownership))


def _slot(root, slot, owner, mounts):
    if _kind(slot.lstat()) != "directory" or slot in mounts or os.path.ismount(slot):
        raise InstallationError("Slot is not an ordinary installation directory.")
    expected_owner = dict(owner, slot=slot.name.removeprefix("slot-"))
    if _record(slot / "owner.json") != expected_owner:
        raise InstallationError("Slot marker does not match the installation.")
    ownership = _record(slot / "ownership.json")
    receipt = _record(slot / "receipt.json")
    if (set(ownership) != {"schema", "entries"} or ownership["schema"] != 1
            or receipt.get("ownership") != digest(ownership)):
        raise InstallationError("Slot ownership seal is missing or inconsistent.")
    entries = _tree(root, slot, mounts, omit=("receipt.json", "ownership.json"))
    if entries != ownership["entries"]:
        raise InstallationError("Slot contains changed, foreign or missing artifacts.")
    for name in ("ownership.json", "receipt.json"):
        path = slot / name
        entries[path.relative_to(root).as_posix()] = _snapshot(path, mounts)
    return entries, digest(receipt)


def _configuration(root, known):
    state = _record(root / "state.json")
    confirmation = _record(root / "confirmed.json")
    generation = state.get("generation")
    if (state.get("schema") != 1 or type(generation) is not int or generation < 1
            or confirmation != {"generation": generation, "digest": digest(state)}):
        raise InstallationError("Saved configuration could not be verified.")
    records = state["current"], state["previous"]
    if not records[0] or (generation == 1) != (records[1] is None):
        raise InstallationError("Saved configuration could not be verified.")
    for record in filter(None, records):
        if known.get("slot-" + record["slot"]) != record["receipt"]:
            raise InstallationError("A configured generation lacks verified ownership evidence.")


def _resource(component, status, reason, **extra):
    return {"component": component, "status": status, "reason": reason, **extra}


def _external(component, selected, data=()):
    limits = {
        "ollama": ("An independently installed service may serve unrelated clients.", ["models"]),
        "qdrant": ("An independently installed service may serve unrelated clients.", ["collections"]),
        "models": ("The portal reads an operator-supplied model from CRAFT_MODEL.", ["models"]),
        "data": ("The portal uses operator-supplied stores and source files.", ["application-data"]),
    }
    usage, sets = limits[component]
    return _resource(component, "blocked" if selected or set(data).intersection(sets) else "protected",
                     "The installer has no exclusive ownership or removal adapter for this target.",
                     ownership="outside-installer", consumers=usage,
                     data={name: "requested-but-protected" if name in data else "retain"
                           for name in sets})


def _inventory(root, names, owner, mounts):
    entries, known, resources = {}, {}, []
    for name in sorted(names):
        if not re.fullmatch(r"slot-[0-9a-f]{32}", name):
            continue
        try:
            slot, receipt = _slot(root, root / name, owner, mounts)
            known[name] = receipt
            entries.update(slot)
            resources.append(_resource("portal", "owned", "Provisioned slot matches its local seal.",
                                       target=name, files=len(slot)))
        except (OSError, ValueError, InstallationError) as exc:
            reason = str(exc) if isinstance(exc, InstallationError) else "Missing or inaccessible ownership evidence."
            resources.append(_resource("portal", "unverified", reason, target=name))
    config = {"state.json", "confirmed.json"}
    if config & names:
        try:
            _configuration(root, known)
            entries.update({name: _snapshot(root / name, mounts) for name in config})
        except (OSError, ValueError, KeyError, TypeError, InstallationError):
            resources.append(_resource("portal", "unverified", "Configuration or its generations need review."))
    if "reply.json" in names:
        try:
            reply = _record(root / "reply.json")
            if reply.get("craft") != owner["craft"]:
                raise InstallationError("Reply lacks installation ownership evidence.")
            entries["reply.json"] = _snapshot(root / "reply.json", mounts)
        except (OSError, ValueError, InstallationError):
            resources.append(_resource("portal", "unverified", "Reply lacks installation ownership evidence."))
    for name in sorted(names - set(entries) - set(FINAL) - set(known)):
        if not re.fullmatch(r"slot-[0-9a-f]{32}", name) and name not in config | {"reply.json"}:
            if name in {"staging.json", "request.json", "worker.json", ".next"} or name.endswith(".next"):
                resources.append(_resource("portal", "unverified",
                                           "An interrupted installer operation needs reconciliation.", target=name))
            else:
                resources.append(_resource("unknown", "unverified", "No installer ownership evidence.", target=name))
    return entries, resources


def _plain_root(root, mounts):
    info = root.lstat()
    evidence = _snapshot(root, mounts)
    if evidence[0] != "directory" or (os.name == "posix" and
            (info.st_mode & 0o077 or info.st_uid != os.geteuid())):
        raise InstallationError("Select a private local installation directory owned by the operator.")
    return evidence


def _scan(root, names, root_id, mounts):
    if "installation.json" not in names:
        unknown = [_resource("unknown", "unverified", "No installation marker.", target=name)
                   for name in sorted(names)]
        return {}, {}, unknown, False
    owner = _record(root / "installation.json")
    installation = owner.get("craft")
    if not isinstance(installation, str) or not re.fullmatch(r"[0-9a-f]{32}", installation):
        raise InstallationError("Invalid installation marker. Preserve the directory for review.")
    if owner.get("root") != root_id or set(owner.get("locks", {})) != set(LOCKS):
        unknown = [_resource("portal", "unverified", "No verified root and lock baseline.", target=name)
                   for name in sorted(names)]
        return {}, {}, unknown, False
    final = {name: _lock_snapshot(root / name) for name in LOCKS}
    final["installation.json"] = _snapshot(root / "installation.json", mounts)
    if any(final[name][:-1] != owner["locks"][name] for name in LOCKS):
        raise InstallationError("An installer lock was replaced or changed. Preserve the installation.")
    entries, resources = _inventory(root, names, owner, mounts)
    return entries, final, resources, True


def _parts(name):
    if not isinstance(name, str):
        raise InstallationError("Invalid removal journal path.")
    parts = name.split("/")
    if any(part in {"", ".", ".."} or "\\" in part or ":" in part or "\0" in part for part in parts):
        raise InstallationError("Invalid removal journal path.")
    return parts


def _plan(root, root_id, mounts, args):
    names = {path.name for path in root.iterdir()}
    entries, final, resources, verified = _scan(root, names, root_id, mounts)
    selection = sorted(set(getattr(args, "component", ())))
    data = sorted(set(getattr(args, "data", ())))
    full = getattr(args, "all", False)
    portal = full or "portal" in selection
    resources.extend(_external(component, component in selection, data)
                     for component in (*COMPONENTS[1:], "data"))
    resources.append(_resource("portal", "owned" if verified else "unverified",
                               "All generations are removed together; there is no portal or rollback afterwards.",
                               ownership="installer" if verified else "unknown",
                               consumers="Portal and any bundled Knowledge module.",
                               files=len(entries), data="external and retained"))
    blocked = any(item["status"] == "blocked" or (
        item["status"] == "unverified" and (full or portal and item["component"] == "portal"))
        for item in resources)
    if blocked or not portal or not verified:
        return None, resources
    for name in entries:
        _parts(name)
    return {"schema": 1, "root": root_id, "full": full, "entries": entries,
            "final": final}, resources


def _journal(root, root_id, mounts):
    path = root / JOURNAL
    evidence = _snapshot(path, mounts)
    value = _record(path)
    if (set(value) != {"confirmation", "plan"} or value["confirmation"] != digest(value["plan"])
            or _snapshot(path, mounts) != evidence):
        raise InstallationError("Removal journal is inconsistent. Preserve the installation.")
    plan = value["plan"]
    if (set(plan) != {"schema", "root", "full", "entries", "final"} or plan["schema"] != 1
            or plan["root"] != root_id or type(plan["full"]) is not bool
            or not isinstance(plan["entries"], dict) or set(plan["final"]) != set(FINAL)):
        raise InstallationError("Removal journal does not match this installation.")
    for name in plan["entries"]:
        parts = _parts(name)
        top = parts[0]
        if (top not in {"state.json", "confirmed.json", "reply.json"}
                and not re.fullmatch(r"slot-[0-9a-f]{32}", top)):
            raise InstallationError("Removal journal includes an unsupported target.")
        if len(parts) > 1 and (top not in plan["entries"] or
                "/".join(parts[:-1]) not in plan["entries"]):
            raise InstallationError("Removal journal lacks an owning directory.")
    return plan, evidence


def _current(root, plan, mounts):
    """Reconcile a confirmed selection with the remaining filesystem objects."""
    entries = plan["entries"]
    current = {}
    for name in sorted(entries):
        if "/" in name:
            continue
        path = root / name
        try:
            evidence = _snapshot(path, mounts)
        except FileNotFoundError:
            continue
        if evidence != entries[name]:
            raise InstallationError("Confirmed resource changed. Inspect the remaining installation.")
        current.update(_tree(root, path, mounts) if evidence[0] == "directory" else {name: evidence})
    if any(entries.get(name) != evidence for name, evidence in current.items()):
        raise InstallationError("A selected slot contains new or changed files. Preserve the slot for review.")
    return current


@contextmanager
def _windows_directory(path):
    # Hold a directory open without delete sharing so a checked ancestor
    # cannot be renamed or substituted during a pathname-based operation.
    import ctypes
    from ctypes import wintypes

    kernel = ctypes.WinDLL("kernel32", use_last_error=True)
    create = kernel.CreateFileW
    create.argtypes = (wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD, wintypes.LPVOID,
                       wintypes.DWORD, wintypes.DWORD, wintypes.HANDLE)
    create.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = create(str(path), 0, 3, None, 3, 0x02200000, None)
    if handle == wintypes.HANDLE(-1).value:
        raise ctypes.WinError(ctypes.get_last_error())
    try:
        info = path.lstat()
        if _kind(info) != "directory":
            raise InstallationError("A removal path was redirected.")
        yield _identity(info)
    finally:
        kernel.CloseHandle(handle)


@contextmanager
def _posix_directory(path, parent_fd):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    descriptor = os.open(path, flags, dir_fd=parent_fd)
    try:
        yield _identity(os.fstat(descriptor)), descriptor
    finally:
        os.close(descriptor)


def _delete(root, path, evidence, root_id, entries):
    # Check every ancestor before entering it. POSIX removes through the
    # pinned directory descriptor. Windows pins each pathname ancestor.
    parent_fd = None
    with ExitStack() as stack:
        for parent in reversed(path.parents):
            relative = parent.relative_to(root).as_posix() if parent.is_relative_to(root) else None
            expected = root_id if parent == root else entries.get(relative)
            if os.name == "nt":
                if parent == Path(parent.anchor):
                    continue
                actual = stack.enter_context(_windows_directory(parent))
            else:
                argument = parent if parent_fd is None else parent.name
                actual, parent_fd = stack.enter_context(_posix_directory(argument, parent_fd))
            if expected is not None and actual != expected:
                raise InstallationError("A removal path changed after confirmation.")
        if parent_fd is None:
            actual = _identity(path.lstat())
        else:
            actual = _identity(os.stat(path.name, dir_fd=parent_fd, follow_symlinks=False))
        expected = evidence if evidence[0] == "directory" else evidence[:-1]
        if actual != expected:
            raise InstallationError("A removal target changed after confirmation.")
        argument = path if parent_fd is None else path.name
        if evidence[0] == "file" and not (path.parent == root and path.name in LOCKS):
            if _file(argument, actual, parent_fd=parent_fd) != evidence[-1]:
                raise InstallationError("A removal file changed after confirmation.")
        if evidence[0] == "link" and os.readlink(argument, dir_fd=parent_fd) != evidence[-1]:
            raise InstallationError("A removal link changed after confirmation.")
        operation = os.rmdir if evidence[0] == "directory" else os.unlink
        if parent_fd is None:
            operation(path)
        else:
            operation(path.name, dir_fd=parent_fd)


def _lock_inventory(root, plan, mounts):
    present = set()
    for name, expected in plan["final"].items():
        try:
            path = root / name
            actual = _lock_snapshot(path) if name in LOCKS else _snapshot(path, mounts)
            if actual != expected:
                raise InstallationError("Installer metadata changed during removal.")
            present.add(name)
        except FileNotFoundError:
            continue
    return present


def _verify_runner(root):
    for path in (Path.cwd(), Path(__file__).absolute(), Path(sys.executable).absolute()):
        if path.is_relative_to(root) or path.resolve().is_relative_to(root):
            raise InstallationError("Run removal from an independent Python and checkout outside the installation.")


def _remove_payload(root, plan, mounts, resuming):
    current = _current(root, plan, mounts) if resuming else plan["entries"]
    for name in sorted(current, key=lambda value: value.count("/"), reverse=True):
        _delete(root, root / name, current[name], plan["root"], current)
    if _current(root, plan, mounts):
        raise InstallationError("Selected resources remain. Inspect and resume removal.")
    if plan["full"] and {path.name for path in root.iterdir()} - set(FINAL) - {JOURNAL}:
        raise InstallationError("Unverified entries remain. Keep them for review and resume later.")


def _finish(root, plan, journal, mounts, write):
    # Normal lifecycle commands leave a journaled root alone. The Windows
    # lock handles must close before their own files can be removed.
    present = _lock_inventory(root, plan, mounts)
    if plan["full"]:
        if {path.name for path in root.iterdir()} - present - {JOURNAL}:
            raise InstallationError("Unverified entries remain. Keep them for review and resume later.")
        for name in FINAL:
            if name in present:
                _delete(root, root / name, plan["final"][name], plan["root"], {})
    _delete(root, root / JOURNAL, journal, plan["root"], {})
    if plan["full"]:
        try:
            _delete(root, root, plan["root"], plan["root"], {})
        except OSError:
            # Keep the confirmed selection when the parent denies removal.
            if _identity(root.lstat()) == plan["root"]:
                write(root / JOURNAL, {"plan": plan, "confirmation": digest(plan)})
            raise
        try:
            root.lstat()
        except FileNotFoundError:
            return "removed"
        raise InstallationError("The installation directory is still present. Inspect its current identity.")
    return "component-removed"


def _result(status, resources=(), **details):
    return {"status": status, "resources": list(resources), **details}


def run(args, lock, write):
    root = _root_path(args.root)
    mounts = _mounts()
    try:
        root_id = _plain_root(root, mounts)
    except FileNotFoundError:
        return _result("absent")
    names = {path.name for path in root.iterdir()}
    pending = JOURNAL in names
    if args.action == "scan-remnants":
        if pending:
            plan, _ = _journal(root, root_id, mounts)
            return _result("removal-pending", remaining=len(_current(root, plan, mounts)),
                           next="Review the selection and run uninstall --resume.")
        _, resources = _plan(root, root_id, mounts, args)
        return _result("inventory", resources)
    if args.resume != pending:
        if pending:
            raise InstallationError("Confirmed removal is pending. Review it with scan-remnants and resume.")
        raise InstallationError("No confirmed removal is pending.")
    if not args.resume and not (args.all or args.component or args.data):
        raise InstallationError("Choose --all, --component or --data.")
    if args.all and args.component or args.resume and (args.all or args.component or args.data or args.confirm):
        raise InstallationError("Choose a single removal mode. Resume uses the confirmed selection.")
    if not args.resume and not args.confirm:
        plan, resources = _plan(root, root_id, mounts, args)
        if plan is None:
            return _result("blocked", resources)
        return _result("preview", resources, confirmation=digest(plan),
                       next="Stop managed and independent consumers before confirming exclusive use.")
    if not args.confirm_exclusive_use:
        raise InstallationError("Stop affected consumers and confirm exclusive use before applying or resuming.")
    _verify_runner(root)
    if pending:
        plan, journal = _journal(root, root_id, mounts)
        if not set(LOCKS) <= _lock_inventory(root, plan, mounts):
            if not plan["full"] or _current(root, plan, mounts):
                raise InstallationError("Installer lock is missing. Inspect the incomplete removal.")
            return _completion(root, plan, journal, mounts, write)
    with lock(root / LOCKS[0], existing=True), lock(root / LOCKS[1], existing=True):
        mounts = _mounts()
        if pending:
            plan, journal = _journal(root, root_id, mounts)
            if _lock_inventory(root, plan, mounts) != set(FINAL):
                raise InstallationError("Installer metadata is missing. Inspect the incomplete removal.")
        else:
            if (root / JOURNAL).exists() or root_id != _plain_root(root, mounts):
                raise InstallationError("Installation changed. Obtain a fresh preview.")
            plan, resources = _plan(root, root_id, mounts, args)
            if plan is None or digest(plan) != args.confirm:
                return _result("blocked", resources, next="Obtain and review a fresh preview.")
            write(root / JOURNAL, {"plan": plan, "confirmation": args.confirm})
            plan, journal = _journal(root, root_id, mounts)
        if os.name == "posix":
            with _posix_directory(root, None) as (_, descriptor):
                os.fsync(descriptor)
        _remove_payload(root, plan, mounts, pending)
    return _completion(root, plan, journal, mounts, write)


def _completion(root, plan, journal, mounts, write):
    status = _finish(root, plan, journal, mounts, write)
    remaining = [] if plan["full"] else sorted(path.name for path in root.iterdir())
    return _result(status, removed=["portal"], verified_absent=len(plan["entries"]),
                   retained=["operator-managed data, models and services"], remaining_root_entries=remaining)
