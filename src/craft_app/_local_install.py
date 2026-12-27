"""Run the existing installer for an explicitly confirmed local probe."""

from argparse import Namespace
import os
from uuid import uuid4

from . import installer
from ._installer_packages import InstallationError, _decode_document, _index
from ._installer_uninstall import FINAL, LOCKS, _identity, _record
from ._preview_desktop import DesktopUnavailable, windows_local_appdata
from ._preview_inputs import InputChanged, _directory_chain
from ._windows_setup_acl import private_directories


class LocationProtectionError(InstallationError):
    """The Windows owner or private access rules could not be established."""


class LocationBindingLost(InputChanged):
    """The fresh root or its exclusive ownership could not be confirmed."""


class LocalInstallFailed(InstallationError):
    def __init__(self, *, clean, changed, protection):
        self.clean = clean
        self.changed = changed
        self.protection = protection


def _check_protection(*paths):
    if os.name == "nt" and not private_directories(*paths):
        raise LocationProtectionError("Windows could not verify private folder access.")


def check_user_location(location):
    location.verify()
    if os.name == "nt":
        try:
            base = windows_local_appdata()
        except DesktopUnavailable:
            raise InstallationError("The Local AppData area could not be verified.") from None
        if base not in location.path.parents:
            raise InstallationError("Choose a new folder under your private Local AppData area.")
        _check_protection(location.path.parent)
    elif os.geteuid() == 0:
        raise InstallationError("Run local setup from your regular user account.")


def _remove_failed_root(root, verify_binding):
    verify_binding()
    # A handled pre-commit failure has already collected its candidate slot.
    # Preserve the root if anything besides our initial metadata remains.
    if {item.name for item in root.iterdir()} != set(FINAL):
        return False
    removal = Namespace(action="uninstall", root=root, all=True, component=[], data=[],
                        resume=False, confirm=None, confirm_exclusive_use=False)
    review = installer.execute(removal)
    if review["status"] != "preview" or any(row["status"] == "owned" and row["component"] != "portal"
                                             for row in review["resources"]):
        return False
    removal.confirm = review["confirmation"]
    removal.confirm_exclusive_use = True
    # The uninstaller reacquires both locks and rechecks the approved removal
    # plan. Keep the original setup binding as a separate removal prerequisite.
    installer._uninstall(removal, installer._lock, installer._write, verify_removal=verify_binding)
    return not root.exists() and not root.is_symlink()


def _claim(location):
    root = location.path
    if os.name == "posix":
        parent = os.open(root.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            if _identity(os.fstat(parent)) != location.parents[-1]:
                raise InputChanged("The selected parent directory changed.")
            os.mkdir(root.name, mode=0o700, dir_fd=parent)
            return _identity(os.stat(root.name, dir_fd=parent, follow_symlinks=False))
        finally:
            os.close(parent)
    root.mkdir(mode=0o700)
    return _identity(root.lstat())


def _probe_plan(port):
    return {"schema": 1, "services": [{"name": "portal", "bind": "127.0.0.1", "port": port}]}


def install(location, packages, port, verify_inputs):
    """Use a fresh root and the installer's normal generation and health checks."""
    root = location.path
    manifest = packages.manifest_bytes
    approved = _index(_decode_document(manifest))
    args = Namespace(action="install", root=root, wheelhouse=packages.wheelhouse,
                     manifest=manifest, config=_probe_plan(port), probe=True, confirm_proxy=False)
    verify_inputs()
    check_user_location(location)
    # Never route a pre-existing directory into the installer's normal
    # recovery path. Only this call claims the new name.
    identity = _claim(location)
    owner = None
    supervisor = installer.Supervisor(root)
    binding_failure = None
    held_exclusively = False

    def preserve_root(message):
        nonlocal binding_failure
        binding_failure = LocationBindingLost(message)
        raise binding_failure

    def verify_binding():
        nonlocal binding_failure
        if binding_failure is not None:
            raise binding_failure
        try:
            if _directory_chain(root) != [*location.parents, identity]:
                preserve_root("The selected installation directory changed.")
            _check_protection(root.parent, root)
            if owner is not None and (_record(root / "installation.json") != owner or any(
                    _identity((root / name).lstat()) != owner["locks"][name] for name in LOCKS)):
                preserve_root("The local installation ownership or locks changed.")
        except (LocationBindingLost, LocationProtectionError) as exc:
            binding_failure = exc
            raise
        except Exception:
            preserve_root("The selected installation directory could not be verified.")

    def verify_root(expected):
        verify_binding()
        try:
            entries = {item.name for item in root.iterdir()}
        except OSError:
            preserve_root("The selected installation directory could not be inspected.")
        if entries != expected:
            preserve_root("The selected installation directory contents changed.")

    def verify_cleanup():
        verify_binding()
        try:
            entries = {item.name for item in root.iterdir()}
            expected = {*FINAL, "staging.json", "worker.json", "state.json", "confirmed.json"}
            if "worker.json" in entries and _record(root / "worker.json") != _probe_plan(port):
                preserve_root("The temporary worker configuration changed.")
            if "staging.json" in entries:
                staging = _record(root / "staging.json")
                if staging["building"]:
                    key = installer._id(staging["building"])
                    if "slot-" + key in entries:
                        expected.add(installer._slot(root, key).name)
            if {"state.json", "confirmed.json"} & entries:
                state = installer._state(root)
                expected.add(installer._slot(root, state["current"]["slot"]).name)
            if entries - expected:
                preserve_root("The selected installation directory has unverified entries.")
        except LocationBindingLost:
            raise
        except Exception:
            preserve_root("The installation rollback state could not be verified.")

    try:
        verify_root(set())
        owner = installer.new_marker(root, uuid4().hex)
        installer._write(root / "installation.json", owner)

        def verify_candidate(candidate, *, started):
            record = candidate["current"]
            expected = {*FINAL, "staging.json", "slot-" + installer._id(record["slot"])}
            if started:
                expected.add("worker.json")
            if candidate["probe"] is not True or record["config"] != _probe_plan(port):
                raise InputChanged("The candidate does not match the confirmed loopback plan.")
            verify_inputs()
            verify_root(expected)
            try:
                slot = installer._slot(root, record["slot"])
                if started and _record(root / "worker.json") != _probe_plan(port):
                    preserve_root("The temporary worker configuration changed.")
            except LocationBindingLost:
                raise
            except Exception:
                preserve_root("The candidate slot or worker configuration could not be verified.")
            receipt = _record(slot / "receipt.json")
            if receipt["manifest"] != approved or installer._digest(receipt) != record["receipt"]:
                raise InputChanged("The package receipt does not match the approved manifest.")

        with (installer._lock(root / LOCKS[0], existing=True),
              installer._lock(root / LOCKS[1], existing=True)):
            held_exclusively = True
            verify_root(set(FINAL))
            return installer._control(root, args, supervisor, verify_candidate=verify_candidate,
                                      verify_cleanup=verify_cleanup)
    except (Exception, KeyboardInterrupt) as exc:
        try:
            supervisor.close()
            clean = (held_exclusively and binding_failure is None
                     and _remove_failed_root(root, verify_binding))
        except Exception:
            clean = False
        cause = binding_failure if binding_failure is not None else exc
        raise LocalInstallFailed(clean=clean, changed=isinstance(cause, InputChanged),
                                 protection=isinstance(cause, LocationProtectionError)) from None
