"""Prepare and run an offline desktop launcher for the read-only preview."""

import argparse
from hashlib import sha256
from inspect import getsource
import os
from pathlib import Path
import subprocess
import sys
from threading import Event, Thread
import webbrowser

import craft_shared

from ._installer_packages import InstallationError
from ._installer_preflight import _preflight_inventory
from ._installer_uninstall import _file, _identity
from ._preview_desktop import desktop_dialogs, show_preview_error
from ._preview_inputs import BoundLocation, BoundPackages, _local_path
from .install_preview import _PreviewServer


_REBUILD = ("The approved preview files or Python could not be verified. "
            "Prepare a new starter with the approved local package bundle.")
_DESKTOP = ("The preview could not open a desktop dialog. Use a graphical session "
            "with the required dialog libraries and reopen the starter.")
_BROWSER = ("The local browser could not be opened. Check the graphical browser "
            "available to this session and reopen the starter.")
_NETWORK = "The local preview could not start. Check local networking and reopen the starter."


def _interpreter_digest(executable):
    binary = executable.resolve(strict=True)
    _local_path(binary)
    info = _identity(binary.lstat())
    if info[0] != "file":
        raise InstallationError(_REBUILD)
    return _file(binary, info)


def _approved_packages(wheelhouse, manifest, expected=None):
    packages = BoundPackages(wheelhouse, manifest)
    actual = sha256(packages.manifest_bytes).hexdigest()
    if expected is not None and actual != expected:
        raise InstallationError(_REBUILD)
    _preflight_inventory(wheelhouse, packages.inventory)
    packages.verify()
    return packages, actual


def _desktop_arg(value):
    # Desktop Entry values and Exec arguments each have their own escape layer.
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        raise InstallationError("Use a starter path without control characters.")
    quoted = "".join("\\" + char if char in '\\"\x60$' else char for char in value)
    return '"' + quoted.replace("\\", "\\\\").replace("%", "%%") + '"'


def _make_shortcut(artifact, executable, script):
    if os.name == "nt":
        command = (
            "$ErrorActionPreference='Stop'; "
            "$shell=New-Object -ComObject WScript.Shell; "
            "$link=$shell.CreateShortcut($env:CRAFT_PREVIEW_LINK); "
            "$link.TargetPath=$env:CRAFT_PREVIEW_PYTHON; "
            "$link.Arguments=$env:CRAFT_PREVIEW_ARGUMENTS; $link.Save(); "
            "$saved=$shell.CreateShortcut($env:CRAFT_PREVIEW_LINK); "
            "if($saved.TargetPath -ne $env:CRAFT_PREVIEW_PYTHON -or "
            "$saved.Arguments -ne $env:CRAFT_PREVIEW_ARGUMENTS){exit 1}"
        )
        powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
        result = subprocess.run(
            [str(powershell), "-NoProfile", "-NonInteractive", "-Command", command],
            env=dict(os.environ, CRAFT_PREVIEW_LINK=str(artifact), CRAFT_PREVIEW_PYTHON=str(executable),
                     CRAFT_PREVIEW_ARGUMENTS=subprocess.list2cmdline(["-I", "-B", str(script)])),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15,
        )
        if result.returncode or not artifact.is_file():
            raise InstallationError("The Windows preview shortcut could not be prepared.")
    else:
        exec_line = " ".join(_desktop_arg(value) for value in (str(executable), "-I", "-B", str(script)))
        with artifact.open("x", encoding="utf-8", newline="\n") as output:
            output.write("[Desktop Entry]\nType=Application\nName=CRAFT Preview\n"
                         f"Terminal=false\nExec={exec_line}\n")
        artifact.chmod(0o700)


def prepare(wheelhouse, manifest, output):
    """Create only the two starter files under a new private package directory."""
    if os.name != "nt" and not sys.platform.startswith("linux"):
        raise InstallationError("Prepare the graphical starter on Windows or Linux.")
    wheelhouse, manifest, output = (p.absolute() for p in (wheelhouse, manifest, output))
    executable = Path(sys.executable).absolute()
    if os.name == "nt":
        executable = executable.with_name("pythonw.exe")
    _local_path(executable)
    interpreter_digest = _interpreter_digest(executable)
    _, manifest_digest = _approved_packages(wheelhouse, manifest)
    BoundLocation(output)
    script = output / "preview-launch.py"
    suffix = "lnk" if os.name == "nt" else "desktop"
    artifact = output / f"CRAFT Preview.{suffix}"
    expected_modules = (
        ("craft_app", str(Path(__file__).resolve().with_name("__init__.py"))),
        ("craft_shared", str(Path(craft_shared.__file__).resolve())),
    )
    package_roots = tuple(dict.fromkeys(str(Path(path).parent.parent) for _, path in expected_modules))
    for package_root in package_roots:
        _local_path(Path(package_root))
    arguments = (str(executable), interpreter_digest, str(wheelhouse), str(manifest), manifest_digest)
    # Include the desktop diagnostic before any CRAFT imports. The launcher
    # only imports CRAFT and Shared after checking their prepared locations.
    source = ("import stat\nimport sys\nfrom importlib.util import find_spec\nfrom pathlib import Path\n"
              f"\n{getsource(show_preview_error)}\n"
              "try:\n"
              "    script = Path(__file__).absolute()\n"
              f"    if script != Path({str(script)!r}):\n"
              "        raise ImportError\n"
              "    for part in (*reversed(script.parents), script):\n"
              "        info = part.lstat()\n"
              "        if (stat.S_ISLNK(info.st_mode)\n"
              "                or getattr(info, 'st_file_attributes', 0) & stat.FILE_ATTRIBUTE_REPARSE_POINT):\n"
              "            raise ImportError\n"
              "    if script.resolve(strict=True) != script:\n"
              "        raise ImportError\n"
              f"    for root in {package_roots!r}:\n"
              "        if root not in sys.path:\n            sys.path.append(root)\n"
              f"    for name, path in {expected_modules!r}:\n"
              "        spec = find_spec(name)\n"
              "        if spec is None or spec.origin is None or Path(spec.origin).resolve() != Path(path):\n"
              "            raise ImportError\n"
              "    from craft_app.preview_starter import run_bound\n"
              "except (ImportError, OSError, RuntimeError, ValueError):\n"
              f"    show_preview_error({_REBUILD!r})\n"
              "    raise SystemExit(1) from None\n"
              f"raise SystemExit(run_bound(*{arguments!r}))\n")
    output.mkdir(mode=0o700)
    try:
        with script.open("x", encoding="utf-8", newline="\n") as file:
            file.write(source)
        _make_shortcut(artifact, executable, script)
    except Exception:
        for path in (artifact, script):
            path.unlink(missing_ok=True)
        output.rmdir()
        raise
    return artifact


def _child_name(name):
    # Reuse the location validator for platform reservations and path depth.
    return (bool(name) and name == name.strip() and name not in (".", "..")
            and all(char not in '/\\:<>"|?*' and ord(char) >= 32 and ord(char) != 127 for char in name)
            and not name.endswith("."))


def _serve(browser, target, packages):
    failed = Event()
    with _PreviewServer(packages.wheelhouse, packages.manifest, target_root=target,
                        bound_packages=packages) as server:
        def open_preview():
            try:
                if browser.open(server.origin + server.route):
                    return
            except Exception:
                pass
            failed.set()
            server.shutdown()

        Thread(target=open_preview, daemon=True).start()
        server.serve_forever()
    return not failed.is_set()


def _show_failure(dialogs, text):
    if dialogs is not None:
        try:
            dialogs.error(text)
            return 1
        except Exception:
            pass
    if sys.stderr is not None:
        print(text, file=sys.stderr)
    return 1


def run_bound(executable, interpreter_digest, wheelhouse, manifest, manifest_digest):
    """Use only the inputs captured by a trusted local package preparer."""
    dialogs = None
    try:
        dialogs = desktop_dialogs()
        parent = dialogs.choose_parent()
        if parent is None:
            return 0
        name = dialogs.choose_name()
        if name is None:
            return 0
    except Exception:
        return _show_failure(dialogs, _DESKTOP)
    if not _child_name(name):
        return _show_failure(dialogs, "Enter one new folder name without a path and reopen the starter.")
    try:
        target = parent / name
        _local_path(target)
    except (InstallationError, OSError, ValueError):
        return _show_failure(dialogs, "Choose an unused location on a supported local drive and reopen the starter.")
    try:
        expected = Path(executable)
        if Path(sys.executable).absolute() != expected or _interpreter_digest(expected) != interpreter_digest:
            raise InstallationError(_REBUILD)
        packages, _ = _approved_packages(Path(wheelhouse), Path(manifest), manifest_digest)
    except (InstallationError, OSError, RecursionError, ValueError):
        return _show_failure(dialogs, _REBUILD)
    try:
        browser = webbrowser.get()
    except webbrowser.Error:
        return _show_failure(dialogs, _BROWSER)
    try:
        if not _serve(browser, target, packages):
            return _show_failure(dialogs, _BROWSER)
    except OSError:
        return _show_failure(dialogs, _NETWORK)
    return 0


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    builder = commands.add_parser("prepare", allow_abbrev=False)
    for argument in ("wheelhouse", "manifest", "output"):
        builder.add_argument("--" + argument, required=True, type=Path)
    args = parser.parse_args(argv)
    try:
        prepare(args.wheelhouse, args.manifest, args.output)
    except (InstallationError, OSError, RecursionError, ValueError, subprocess.SubprocessError):
        print(_REBUILD, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
