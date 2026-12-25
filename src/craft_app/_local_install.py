"""Run the existing installer for an explicitly confirmed local probe."""

from argparse import Namespace
import os
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from . import installer
from ._installer_packages import InstallationError
from ._installer_uninstall import FINAL, _identity, _record
from ._preview_desktop import DesktopUnavailable, windows_local_appdata
from ._preview_inputs import InputChanged, _directory_chain


class LocalInstallFailed(InstallationError):
    def __init__(self, *, clean, changed):
        self.clean = clean
        self.changed = changed


def check_user_location(location):
    location.verify()
    if os.name == "nt":
        try:
            base = windows_local_appdata()
        except DesktopUnavailable:
            raise InstallationError("The Local AppData area could not be verified.") from None
        if base not in location.path.parents:
            raise InstallationError("Choose a new folder under your private Local AppData area.")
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


def install(location, packages, port, verify_inputs):
    """Use a fresh root and the installer's normal generation and health checks."""
    plan = {"schema": 1, "services": [{"name": "portal", "bind": "127.0.0.1", "port": port}]}
    root = location.path
    with TemporaryDirectory(prefix="craft-local-setup-") as temporary:
        manifest = Path(temporary) / "manifest.json"
        config = Path(temporary) / "network.json"
        manifest.write_bytes(packages.manifest_bytes)
        installer._write(config, plan)
        args = Namespace(action="install", root=root, wheelhouse=packages.wheelhouse,
                         manifest=manifest, config=config, probe=True, confirm_proxy=False)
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
            owner = installer.new_marker(root, uuid4().hex)
            installer._write(root / "installation.json", owner)

            def verify_root(expected):
                if (_directory_chain(root) != [*location.parents, identity]
                        or _record(root / "installation.json") != owner
                        or {item.name for item in root.iterdir()} != expected):
                    raise InputChanged("The selected installation directory changed.")

            def before_commit(candidate):
                verify_inputs()
                verify_root({*FINAL, "staging.json", "slot-" + candidate["current"]["slot"]})

            with installer._lock(root / "control.lock", existing=True):
                verify_root(set(FINAL))
                return installer._control(root, args, supervisor, before_commit=before_commit)
        except (Exception, KeyboardInterrupt) as exc:
            supervisor.close()
            try:
                clean = (_directory_chain(root.parent) == location.parents
                         and _remove_failed_root(root, owner, identity))
            except Exception:
                clean = False
            raise LocalInstallFailed(clean=clean, changed=isinstance(exc, InputChanged)) from None
        finally:
            supervisor.close()
