"""Run the existing installer for an explicitly confirmed local probe."""

from argparse import Namespace
import os
from uuid import uuid4

from . import installer
from ._installer_packages import InstallationError, _decode_document, _index
from ._installer_uninstall import FINAL, _identity, _record
from ._preview_desktop import DesktopUnavailable, windows_local_appdata
from ._preview_inputs import InputChanged, _directory_chain
from ._windows_setup_acl import private_directories


class LocationProtectionError(InstallationError):
    """The Windows owner or private access rules could not be established."""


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


def _remove_failed_root(root, owner, identity):
    if _identity(root.lstat()) != identity:
        return False
    entries = {item.name for item in root.iterdir()}
    if not entries:
        root.rmdir()
        return True
    # A handled pre-commit failure has already collected its candidate slot.
    # Preserve the root if anything besides our initial metadata remains.
    if not owner or entries != set(FINAL):
        return False
    if _record(root / "installation.json") != owner:
        return False
    removal = Namespace(action="uninstall", root=root, all=True, component=[], data=[],
                        resume=False, confirm=None, confirm_exclusive_use=False)
    review = installer.execute(removal)
    if review["status"] != "preview" or any(row["status"] == "owned" and row["component"] != "portal"
                                             for row in review["resources"]):
        return False
    removal.confirm = review["confirmation"]
    removal.confirm_exclusive_use = True
    installer.execute(removal)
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
    try:
        if _directory_chain(root) != [*location.parents, identity] or any(root.iterdir()):
            raise InputChanged("The selected installation directory changed.")
        _check_protection(root.parent, root)
        owner = installer.new_marker(root, uuid4().hex)
        installer._write(root / "installation.json", owner)

        def verify_root(expected):
            if (_directory_chain(root) != [*location.parents, identity]
                    or _record(root / "installation.json") != owner
                    or {item.name for item in root.iterdir()} != expected):
                raise InputChanged("The selected installation directory changed.")
            _check_protection(root.parent, root)

        def verify_candidate(candidate):
            record = candidate["current"]
            if candidate["probe"] is not True or record["config"] != _probe_plan(port):
                raise InputChanged("The candidate does not match the confirmed loopback plan.")
            slot = installer._slot(root, record["slot"])
            verify_inputs()
            verify_root({*FINAL, "staging.json", slot.name})
            receipt = _record(slot / "receipt.json")
            if receipt["manifest"] != approved or installer._digest(receipt) != record["receipt"]:
                raise InputChanged("The package receipt does not match the approved manifest.")

        with installer._lock(root / "control.lock", existing=True):
            verify_root(set(FINAL))
            return installer._control(root, args, supervisor, verify_candidate=verify_candidate)
    except (Exception, KeyboardInterrupt) as exc:
        supervisor.close()
        try:
            clean = (_directory_chain(root.parent) == location.parents
                     and _remove_failed_root(root, owner, identity))
        except Exception:
            clean = False
        raise LocalInstallFailed(clean=clean, changed=isinstance(exc, InputChanged),
                                 protection=isinstance(exc, LocationProtectionError)) from None
    finally:
        supervisor.close()
