"""Read-only input bindings for a preview launched with a selected location."""

import os
from pathlib import Path
import re
import sys

from ._installer_packages import InstallationError, _decode_document, _DOCUMENT_LIMIT, _index
from ._installer_uninstall import _file, _identity


_PATH_LIMIT = 32
_LOCAL_LINUX_FILESYSTEMS = {"btrfs", "ext2", "ext3", "ext4", "f2fs", "jfs", "ramfs",
                            "tmpfs", "xfs", "zfs"}


class InputChanged(InstallationError):
    """A selection no longer matches the launcher inspection."""


def _local_path(path):
    if (not path.is_absolute() or path.anchor == "//" or path.drive.startswith("\\\\") or ".." in path.parts
            or len(path.parts) > _PATH_LIMIT):
        raise InstallationError("Choose a short, absolute path on local storage.")
    if os.name == "nt":
        from ctypes import c_uint, c_wchar_p, windll

        reserved = getattr(os.path, "isreserved", None)
        drive_type = windll.kernel32.GetDriveTypeW
        drive_type.argtypes = [c_wchar_p]
        drive_type.restype = c_uint
        if (drive_type(path.anchor) not in (2, 3, 6)
                or any(part.endswith((" ", ".")) or ":" in part
                       or (reserved(part) if reserved else Path(part).is_reserved())
                       for part in path.parts[1:])):
            raise InstallationError("Choose a plain path on a local drive.")
    elif sys.platform.startswith("linux"):
        # Inspect the mount table before traversing a path that might be remote.
        with open("/proc/self/mountinfo", encoding="utf-8", errors="surrogateescape") as mounts:
            for entry in mounts:
                mount, _, backing = entry.partition(" - ")
                point = Path(re.sub(r"\\([0-7]{3})", lambda m: chr(int(m[1], 8)), mount.split()[4]))
                if (point == path or point in path.parents) and backing.split()[0] not in _LOCAL_LINUX_FILESYSTEMS:
                    raise InstallationError("Choose a path on a supported local filesystem.")


def _directory_chain(path):
    identities = []
    for ancestor in (*reversed(path.parents), path):
        identity = _identity(ancestor.lstat())
        if identity[0] != "directory":
            raise InstallationError("Choose a path through plain directories.")
        identities.append(identity)
    return identities


def _plain_file(path):
    identity = _identity(path.lstat())
    if identity[0] != "file":
        raise InstallationError("Choose an unlinked, regular input file.")
    return identity


class BoundLocation:
    def __init__(self, path):
        self.path = path
        self.parents = self.inspect()

    def inspect(self):
        _local_path(self.path)
        if self.path == self.path.parent:
            raise InstallationError("Choose a subdirectory as the installation location.")
        parents = _directory_chain(self.path.parent)
        _, _, _, mode, owner = parents[-1]
        if os.name == "posix" and (mode & 0o077 or owner != os.geteuid()):
            raise InstallationError("Choose a location under a private directory you own.")
        try:
            self.path.lstat()
        except FileNotFoundError:
            return parents
        raise InstallationError("Choose an unused installation location.")

    def verify(self):
        if self.inspect() != self.parents:
            raise InputChanged("The selected parent directory changed.")


class BoundPackages:
    def __init__(self, wheelhouse, manifest):
        self.wheelhouse = wheelhouse
        self.manifest = manifest
        self.locations = self.inspect()
        self.manifest_bytes = _file(manifest, self.locations[2], _DOCUMENT_LIMIT)
        self.inventory = _index(_decode_document(self.manifest_bytes))
        self.wheels = self.inspect_wheels()

    def inspect(self):
        _local_path(self.wheelhouse)
        _local_path(self.manifest)
        return (_directory_chain(self.wheelhouse), _directory_chain(self.manifest.parent),
                _plain_file(self.manifest))

    def inspect_wheels(self):
        return [_plain_file(self.wheelhouse / name) for name in self.inventory["wheels"]]

    def verify(self):
        if (self.inspect() != self.locations
                or _file(self.manifest, self.locations[2], _DOCUMENT_LIMIT) != self.manifest_bytes
                or self.inspect_wheels() != self.wheels):
            raise InputChanged("The selected package inputs changed.")
