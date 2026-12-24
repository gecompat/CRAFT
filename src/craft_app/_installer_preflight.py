"""Statically qualify an approved wheelhouse for the current Python target."""

from contextlib import contextmanager
from pathlib import Path
from platform import python_version
import re
import sys
import sysconfig

from ._installer_packages import InstallationError, _index, _verified_metadata, _versions, read


@contextmanager
def _bundled_packaging():
    """Use the interpreter's trusted bootstrap, never a package under review."""
    try:
        import ensurepip
    except ImportError:
        raise InstallationError("Preflight needs an interpreter with an ensurepip bundle.") from None
    filename = f"pip-{ensurepip.version()}-py3-none-any.whl"
    bundled = Path(ensurepip.__file__).parent / "_bundled"
    wheel_dir = sysconfig.get_config_var("WHEEL_PKG_DIR")
    for directory in (Path(wheel_dir) if wheel_dir else bundled, bundled):
        wheel = directory / filename
        if wheel.is_file():
            break
    else:
        raise InstallationError("Preflight needs an interpreter with an ensurepip bundle.")
    sys.path.insert(0, str(wheel))
    try:
        yield
    finally:
        sys.path.remove(str(wheel))


def _check_wheel(filename, dist_info, fields, wheel_fields, identity, target_tags):
    from pip._vendor.packaging.specifiers import SpecifierSet
    from pip._vendor.packaging.tags import parse_tag
    from pip._vendor.packaging.utils import parse_wheel_filename
    from pip._vendor.packaging.version import Version

    try:
        name, version, _, tags = parse_wheel_filename(filename)
        declared_name, declared_version = identity
        expected_info = "-".join(filename.split("-", 2)[:2]) + ".dist-info"
        if (name, version, dist_info) != (declared_name, Version(declared_version), expected_info):
            raise InstallationError("Wheel filename and package metadata disagree.")
        wheel_version = wheel_fields.get_all("Wheel-Version", [])
        purelib = wheel_fields.get_all("Root-Is-Purelib", [])
        file_tags = set()
        for value in wheel_fields.get_all("Tag", []):
            file_tags.update(parse_tag(value))
        if (wheel_fields.defects or len(wheel_version) != 1
                or not re.fullmatch(r"1\.[0-9]+", wheel_version[0])
                or purelib not in (["true"], ["false"]) or file_tags != tags):
            raise InstallationError("Unsupported or inconsistent wheel header.")
        if tags.isdisjoint(target_tags):
            raise InstallationError("Wheel is incompatible with this Python platform.")
        python = fields.get_all("Requires-Python", [])
        if len(python) > 1:
            raise InstallationError("Ambiguous Python requirement in wheel metadata.")
        if python and not SpecifierSet(python[0]).contains(python_version(), prereleases=True):
            raise InstallationError("Wheel requires a different Python version.")
    except ValueError:
        raise InstallationError("Invalid wheel version, tags or Python requirement.") from None


def _check_dependencies(versions, metadata):
    from pip._vendor.packaging.requirements import InvalidRequirement, Requirement
    from pip._vendor.packaging.utils import canonicalize_name

    try:
        requires = {name: [Requirement(value) for value in fields.get_all("Requires-Dist", [])]
                    for name, fields in metadata.items()}
    except InvalidRequirement:
        raise InstallationError("Invalid dependency requirement in wheel metadata.") from None
    extras = {name: {canonicalize_name(value) for value in fields.get_all("Provides-Extra", [])}
              for name, fields in metadata.items()}
    # Every approved wheel is installed explicitly. Evaluate its base
    # dependencies and follow only the extras requested by those wheels.
    pending = [(name, "") for name in versions]
    checked = set()
    while pending:
        name, extra = pending.pop()
        if (name, extra) in checked:
            continue
        checked.add((name, extra))
        for requirement in requires[name]:
            if requirement.marker and not requirement.marker.evaluate({"extra": extra}):
                continue
            if requirement.url:
                raise InstallationError("Active direct URL dependencies are unsupported offline.")
            dependency = canonicalize_name(requirement.name)
            if dependency not in versions:
                raise InstallationError("An active dependency wheel is missing from the manifest.")
            if not requirement.specifier.contains(versions[dependency], prereleases=True):
                raise InstallationError("An active dependency requires a different wheel version.")
            for requested in map(canonicalize_name, requirement.extras):
                if requested not in extras[dependency]:
                    raise InstallationError("An active dependency requests an unavailable extra.")
                pending.append((dependency, requested))


def preflight(wheelhouse, manifest):
    """Check declared wheel compatibility without installation or package imports."""
    return _preflight_inventory(wheelhouse, read(manifest))


def _preflight_inventory(wheelhouse, document):
    document = _index(document)
    with _bundled_packaging():
        try:
            from pip._vendor.packaging.tags import sys_tags
        except ImportError:
            raise InstallationError("The ensurepip bundle lacks the wheel compatibility checker.") from None
        target_tags = set(sys_tags())
        identities = []
        metadata = {}
        for filename, digest in document["wheels"].items():
            dist_info, fields, wheel_fields, identity = _verified_metadata(wheelhouse / filename, digest)
            _check_wheel(filename, dist_info, fields, wheel_fields, identity, target_tags)
            identities.append(identity)
            metadata[identity[0]] = fields
        versions = _versions(document, identities)
        _check_dependencies(versions, metadata)
    return {"preflight": True, "release": document["release"], "wheel_count": len(versions),
            "versions": {name: versions[name] for name in document["commits"]}}
