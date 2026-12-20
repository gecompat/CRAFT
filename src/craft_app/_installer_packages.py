"""Build a self-contained candidate from an operator-approved wheel inventory."""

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
from zipfile import ZipFile


class InstallationError(Exception):
    """Only operator-safe messages may be presented by the CLI."""


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise InstallationError("Duplicate JSON field. Supply an unambiguous document.")
    return result


def read(path):
    with path.open("rb") as stream:
        raw = stream.read(1024 * 1024 + 1)
    if len(raw) > 1024 * 1024:
        raise InstallationError("Document too large. Check the selected file.")
    return json.loads(raw.decode("utf-8-sig"), object_pairs_hook=_unique)


def interpreter(slot):
    return slot / "env" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")


def _run(python, *args, data=None, timeout=300):
    env = {k: v for k, v in os.environ.items()
           if k.upper() in {"PATH", "SYSTEMROOT", "WINDIR", "TMP", "TEMP", "TMPDIR",
                            "PATHEXT", "SYSTEMDRIVE", "LANG", "LC_ALL", "COMSPEC"}}
    env["PIP_CONFIG_FILE"] = os.devnull
    result = subprocess.run([python, "-I", "-B", *args], env=env, timeout=timeout,
                            input=json.dumps(data).encode("ascii") if data else b"",
                            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)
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
    required = {"craft-evidence", "craft-evidence-shared"}
    if (not isinstance(document, dict)
            or set(document) != {"schema", "release", "commits", "wheels"}
            or type(document["schema"]) is not int or document["schema"] != 1
            or not isinstance(document["release"], str)
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.-]{0,63}", document["release"])
            or not isinstance(document["commits"], dict)
            or set(document["commits"]) not in (required, required | {"craft-knowledge"})
            or any(not isinstance(value, str) or not re.fullmatch("[0-9a-f]{40}", value)
                   for value in document["commits"].values())
            or not isinstance(document["wheels"], dict) or not document["wheels"]):
        raise InstallationError("Expected a complete approved release manifest.")
    for name, digest in document["wheels"].items():
        if (not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+-]*\.whl", name)
                or not isinstance(digest, str) or not re.fullmatch("[0-9a-f]{64}", digest)):
            raise InstallationError("Invalid wheel name or SHA-256 digest.")
    return document


def _copy_verified(source, target, digest):
    if not source.is_file() or source.is_symlink():
        raise InstallationError("Required wheel absent. Restore the approved wheelhouse.")
    checksum = hashlib.sha256()
    with source.open("rb") as src, target.open("xb") as dst:
        while block := src.read(1024 * 1024):
            checksum.update(block)
            dst.write(block)
    if checksum.hexdigest() != digest:
        raise InstallationError("Wheel checksum mismatch. Verify the approved source.")
    with ZipFile(target) as wheel:
        records = [name for name in wheel.namelist()
                   if name.count("/") == 1 and name.endswith(".dist-info/METADATA")]
        if len(records) != 1:
            raise InstallationError("Expected one top-level wheel metadata record.")
        metadata = records[0]
        fields = BytesParser().parsebytes(wheel.read(metadata), headersonly=True)
    name = re.sub(r"[-_.]+", "-", fields["Name"]).lower()
    version = fields["Version"]
    if (not re.fullmatch(r"[a-z0-9][a-z0-9-]*", name) or name == "pip"
            or not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_.+!-]*", version)):
        raise InstallationError("Unsupported wheel metadata. Check the release.")
    return name, version


def provision(slot, wheelhouse, manifest):
    document = _index(read(manifest))
    versions = {}
    requirements = []
    with tempfile.TemporaryDirectory(dir=slot) as temp:
        cache = Path(temp)
        for filename, digest in document["wheels"].items():
            name, version = _copy_verified(wheelhouse / filename, cache / filename, digest)
            if name in versions:
                raise InstallationError("Select exactly one wheel per package and target.")
            versions[name] = version
            requirements.append(f"{name}=={version} --hash=sha256:{digest}\n")
        if (set(versions) & {"craft-evidence", "craft-evidence-shared", "craft-knowledge"}
                != set(document["commits"])):
            raise InstallationError("Application wheels and approved commits must match.")
        locked = cache / "requirements.txt"
        locked.write_text("".join(requirements), encoding="ascii")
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
