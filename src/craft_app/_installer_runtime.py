"""Inspect the candidate with its own interpreter and installed dependencies."""

from importlib.metadata import version
from inspect import signature
import json
import sys


def main():
    from craft_shared.network import NetworkError, preflight, validate

    request = json.load(sys.stdin)
    try:
        config = validate(request["config"])
        if request["operation"] == "bind":
            preflight(config)
        else:
            for package, expected in request["versions"].items():
                if version(package) != expected:
                    raise ValueError
            # Load the actual entry point, including native dependencies.
            import craft_app.__main__  # noqa: F401
            if "knowledge" in config.get("modules", []):
                from craft_knowledge.core import Knowledge
                if not {"basis", "released"} <= signature(Knowledge).parameters.keys():
                    raise ValueError
    except NetworkError as error:
        print(json.dumps({"error": str(error)}))
        return
    print(json.dumps({"config": config}))


if __name__ == "__main__":
    main()
