"""Read approved wheel inventories and build self-contained candidates."""

from contextlib import ExitStack
from email.parser import BytesParser
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import BadZipFile, ZipFile


_BASE_PACKAGES = {"craft-evidence", "craft-evidence-shared"}
_ARCHIVE = "craft-archive"
_APPLICATION_PACKAGES = _BASE_PACKAGES | {"craft-knowledge", _ARCHIVE}
_ARCHIVE_VERSION = "0.1.0.dev2"
_DOCUMENT_LIMIT = 1024 * 1024


class InstallationError(Exception):
    """Only operator-safe messages may be presented by the CLI."""


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise InstallationError("Duplicate JSON field. Supply an unambiguous document.")
    return result


def read(path):
    with path.open("rb") as stream:
        return _decode_document(stream.read(_DOCUMENT_LIMIT + 1))


def _decode_document(raw):
    if len(raw) > _DOCUMENT_LIMIT:
        raise InstallationError("Document too large. Check the selected file.")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)


def interpreter(slot):
    return slot / "env" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _child_flags():
    if os.name == "nt" and Path(sys.executable).name.lower() == "pythonw.exe":
        return subprocess.CREATE_NO_WINDOW
    return 0


def _run(python, *args, data=None, timeout=300):
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR",
                            "PATHEXT", "SYSTEMDRIVE", "LANG", "LC_ALL", "COMSPEC"}}
    env["PIP_CONFIG_FILE"] = os.devnull
    result = subprocess.run([python, "-I", "-B", *args], env=env, timeout=timeout,
                            input=json.dumps(data).encode("ascii") if data else b"",
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, creationflags=_child_flags())
    if result.returncode:
        raise InstallationError("Candidate failed. Check Python, wheel versions, dependencies "
                                "and platform compatibility.")
    return result.stdout


def inspect_config(slot, config, versions=None):
    """Use the validator actually installed in this slot, even during rollback."""
    check = Path(__file__).with_name("_installer_runtime.py")
    reply = json.loads(_run(interpreter(slot), check, timeout=45, data={
        "operation": "bind" if versions is None else "check",
        "config": config, "versions": versions,
    }))
    if "error" in reply:
        raise InstallationError(reply["error"])
    return reply["config"]


def _index(document):
    if (not isinstance(document, dict)
            or set(document) != {"schema", "release", "commits", "wheels"}
            or type(document["schema"]) is not int or document["schema"] != 1
            or not isinstance(document["release"], str)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", document["release"])
            or not isinstance(document["commits"], dict)
            or not _BASE_PACKAGES <= document["commits"].keys() <= _APPLICATION_PACKAGES
            or any(not isinstance(value, str) or not re.fullmatch("[0-9a-f]{40}", value)
                   for value in document["commits"].values())
            or not isinstance(document["wheels"], dict) or not document["wheels"]):
        raise InstallationError("Expected a complete approved release manifest.")
    for name, digest in document["wheels"].items():
        if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]*\.whl", name)
                or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
            raise InstallationError("Invalid wheel name or SHA-256 digest.")
    return document


def _verified_metadata(source, digest, target=None):
    if not source.is_file() or source.is_symlink():
        raise InstallationError("Required wheel absent. Restore the approved wheelhouse.")
    checksum = hashlib.sha256()
    with ExitStack() as stack:
        src = stack.enter_context(source.open("rb"))
        dst = stack.enter_context(target.open("x+b")) if target is not None else None
        while block := src.read(1024 * 1024):
            checksum.update(block)
            if dst is not None:
                dst.write(block)
        if checksum.hexdigest() != digest:
            raise InstallationError("Wheel checksum mismatch. Verify the approved source.")
        try:
            with ZipFile(dst if dst is not None else src) as wheel:
                records = [item for item in wheel.infolist() if item.filename.count("/") == 1
                           and item.filename.endswith(".dist-info/METADATA")]
                if len(records) != 1 or records[0].file_size > 1024 * 1024:
                    raise InstallationError("Expected one top-level wheel metadata record up to 1 MiB.")
                metadata = records[0]
                dist_info = metadata.filename.rsplit("/", 1)[0]
                paths = wheel.namelist()
                if any(paths.count(f"{dist_info}/{name}") != 1 for name in ("WHEEL", "RECORD")):
                    raise InstallationError("Incomplete wheel metadata. Check the approved release.")
                wheel_info = wheel.getinfo(f"{dist_info}/WHEEL")
                if wheel_info.file_size > 64 * 1024:
                    raise InstallationError("Wheel header too large. Check the approved release.")
                parser = BytesParser()
                fields = parser.parsebytes(wheel.read(metadata), headersonly=True)
                wheel_fields = parser.parsebytes(wheel.read(wheel_info), headersonly=True)
                identity = _identity(fields)
                if identity[0] == _ARCHIVE and paths.count("craft_archive/__init__.py") != 1:
                    raise InstallationError("The Archive wheel must provide the craft_archive package.")
        except BadZipFile:
            raise InstallationError("Invalid wheel archive. Check the approved release.") from None
    return dist_info, fields, wheel_fields, identity


def _identity(fields):
    names = fields.get_all("Name", [])
    versions = fields.get_all("Version", [])
    if fields.defects or len(names) != 1 or len(versions) != 1:
        raise InstallationError("Missing or ambiguous wheel metadata. Check the release.")
    name = re.sub(r"[-_.]+", "-", names[0]).lower()
    version = versions[0]
    if (not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name) or name == "pip"
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+!-]*", version)):
        raise InstallationError("Unsupported wheel metadata. Check the release.")
    return name, version


def _copy_verified(source, target, digest):
    _, _, _, identity = _verified_metadata(source, digest, target)
    return identity


def _versions(document, identities):
    versions = {}
    for name, version in identities:
        if name in versions:
            raise InstallationError("Select exactly one wheel per package and target.")
        versions[name] = version
    if versions.keys() & _APPLICATION_PACKAGES != document["commits"].keys():
        raise InstallationError("Application wheels and approved commits must match.")
    if _ARCHIVE in versions and versions[_ARCHIVE] != _ARCHIVE_VERSION:
        raise InstallationError(f"The supported Archive wheel version is {_ARCHIVE_VERSION}.")
    return versions


def provision(slot, wheelhouse, manifest):
    document = _index(_decode_document(manifest) if isinstance(manifest, bytes) else read(manifest))
    with tempfile.TemporaryDirectory(dir=slot) as temp:
        cache = Path(temp)
        verified = {filename: _copy_verified(wheelhouse / filename, cache / filename, digest)
                    for filename, digest in document["wheels"].items()}
        versions = _versions(document, verified.values())
        locked = cache / "requirements.txt"
        locked.write_text("".join(
            f"{name}=={version} --hash=sha256:{document['wheels'][filename]}\n"
            for filename, (name, version) in verified.items()
        ), encoding="ascii")
        if shutil.disk_usage(slot).free < sum(p.stat().st_size for p in cache.iterdir()):
            raise InstallationError("Free space insufficient. Preserve the previous installation.")
        _run(sys.executable, "-m", "venv", "--without-pip", slot / "env")
        python = interpreter(slot)
        _run(python, "-m", "ensurepip")
        pip = ("-m", "pip", "--isolated", "--disable-pip-version-check", "--no-cache-dir")
        # No dependency resolution against external sources. Every package is
        # named explicitly, then checked against installed dependency metadata.
        _run(python, *pip, "install", "--no-index", "--only-binary=:all:", "--no-deps",
             "--require-hashes", "--no-compile", "--find-links", cache, "-r", locked)
        _run(python, *pip, "check")
    return {"manifest": document, "versions": versions}
