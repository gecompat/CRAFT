"""Use local accounts and administrative recovery at a trusted local terminal."""

import argparse
from dataclasses import asdict
import json
from getpass import getpass, GetPassWarning
import sys
import warnings

from ._mcp_startup import _mcp_runtime_imports


def _private_password(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", GetPassWarning)
        return getpass(prompt)


def _new_password():
    password = _private_password("New password: ")
    if password != _private_password("Confirm new password: "):
        raise ValueError("Passwords differ")
    return password


def _launch(args):
    def authenticate(rights):
        accounts = LocalAccounts.for_launcher(rights)
        if args.login is None:
            return accounts.sign_in_from_os()
        return accounts.sign_in(args.login, _private_password("Password: "))

    start = _mcp_session if args.transport == "mcp" else _session
    catalog, token = start(args.knowledge, authenticate=authenticate)
    _run_local_client(args.transport, catalog, token)


def _parser():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    actions = parser.add_subparsers(dest="action", required=True)

    setup = actions.add_parser("setup", help="Create the first local administrator",
                               allow_abbrev=False)
    setup.add_argument("login")
    setup.add_argument("display_name")
    setup.add_argument("--separate-admin", action="store_true")

    add = actions.add_parser("add", help="Create a local account with no content access",
                             allow_abbrev=False)
    add.add_argument("login")
    add.add_argument("display_name")
    add.add_argument("--administrator", required=True)

    link = actions.add_parser("link-os", help="Enable native sign-in for a local account",
                              allow_abbrev=False)
    link.add_argument("login")
    link.add_argument("--replace-link", action="store_true")

    launch = actions.add_parser("launch", help="Start a local client", allow_abbrev=False)
    launch.add_argument("transport", choices=("mcp", "portal"))
    launch.add_argument("--login", help="Choose local password sign-in")
    launch.add_argument("--knowledge", action="store_true")

    enable = actions.add_parser("enable-recovery", help="Enroll local administrative recovery",
                                allow_abbrev=False)
    enable.add_argument("login")
    enable.add_argument("--adopt-legacy-admin", action="store_true")

    recover = actions.add_parser("recover-admin", help="Restore local administrative access",
                                 allow_abbrev=False)
    recover.add_argument("login")

    block = actions.add_parser("block", help="Block account access and end active sessions",
                               allow_abbrev=False)
    block.add_argument("login")
    block.add_argument("--administrator", required=True)

    membership = actions.add_parser("remove-membership", help="Remove one group membership",
                                    allow_abbrev=False)
    membership.add_argument("login")
    membership.add_argument("group")
    membership.add_argument("--administrator", required=True)

    analysis = actions.add_parser("analyze-departure", help="Preview departure in the base",
                                  allow_abbrev=False)
    analysis.add_argument("login")
    analysis.add_argument("mode", choices=("regular", "immediate", "partial"))
    analysis.add_argument("--membership")
    analysis.add_argument("--administrator", required=True)

    return parser


def main(argv=None):
    _run(_parser().parse_args(argv))


def _run(args):
    if args.action == "launch":
        _launch(args)
        return

    rights, _ = _open_authority()
    accounts = LocalAccounts.for_launcher(rights)
    if args.action == "setup":
        accounts.provision(args.login, args.display_name, _new_password(), first=True,
                           separate_admin=args.separate_admin, enable_recovery=True)
    elif args.action == "add":
        administrator = (args.administrator, _private_password("Administrator password: "))
        accounts.provision(args.login, args.display_name, _new_password(), admin=administrator)
    elif args.action == "link-os":
        accounts.link_os(args.login, _private_password("Password: "), replace_link=args.replace_link)
    elif args.action == "enable-recovery":
        accounts.enable_admin_recovery(args.login, _private_password("Administrator password: "),
                                       adopt_legacy_admin=args.adopt_legacy_admin)
    elif args.action == "recover-admin":
        accounts.recover_admin(args.login, _new_password())
    else:
        administrator = (args.administrator, _private_password("Administrator password: "))
        if args.action == "analyze-departure":
            report = accounts.analyze_departure(args.login, mode=args.mode,
                                                membership=args.membership, admin=administrator)
            print(json.dumps({**asdict(report), "coverage": "base_only",
                              "complete": report.complete}, sort_keys=True))
            return
        if args.action == "block":
            accounts.block(args.login, admin=administrator)
        else:
            accounts.remove_membership(args.login, args.group, admin=administrator)
    print("Local account operation completed.")


_cli_args = _parser().parse_args() if __name__ == "__main__" else None
with _mcp_runtime_imports(
        _cli_args is not None and _cli_args.action == "launch" and _cli_args.transport == "mcp"):
    from .__main__ import _MCPStartupFailure, _mcp_session, _open_authority, _run_local_client, _session
    from .accounts import LocalAccounts

if __name__ == "__main__":
    try:
        _run(_cli_args)
    except _MCPStartupFailure as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit("Local account operation failed: " + type(error).__name__)
