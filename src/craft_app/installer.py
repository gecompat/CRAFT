"""Install and supervise a local CRAFT portal from approved offline wheels."""

import argparse
from contextlib import ExitStack, closing, contextmanager
from http.client import HTTPConnection
from ipaddress import ip_address
import json
import os
from pathlib import Path
import queue
import re
import shutil
import signal
import ssl
import subprocess
import sys
import threading
import time
from urllib.parse import urlsplit
from uuid import uuid4

from ._installer_packages import InstallationError, _child_flags, inspect_config, interpreter, provision, read
from ._installer_uninstall import (COMPONENTS, DATA, JOURNAL, MANAGED_DATA, digest as _digest,
                                   install_component, new_marker, run as _uninstall, seal_slot)


def _write(path, value):
    with open(path, "xb", opener=_private) as stream:
        stream.write(json.dumps(value, sort_keys=True).encode("ascii") + b"\n")
        stream.flush()
        os.fsync(stream.fileno())


def _private(path, flags):
    return os.open(path, flags, 0o600)


def _replace(path, value):
    temp = path.with_suffix(".next")
    temp.unlink(missing_ok=True)
    try:
        _write(temp, value)
        _retry_access(os.replace, temp, path)
    finally:
        temp.unlink(missing_ok=True)


def _retry_access(operation, *args):
    # Windows readers can briefly prevent renaming or deleting control files.
    for attempt in range(10):
        try:
            return operation(*args)
        except PermissionError:
            if os.name != "nt" or attempt == 9:
                raise
            time.sleep(0.05)


class Busy(InstallationError):
    pass


@contextmanager
def _lock(path, existing=False):
    # Kernel locks vanish on process exit. Never reclaim a lock by killing a PID.
    with open(path, "r+b" if existing else "a+b", opener=_private) as stream:
        stream.seek(0)
        try:
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(stream.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(stream, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            raise Busy("Installation busy. Check the current operation before retrying.") from None
        yield


def _running(root):
    try:
        with _lock(root / "server.lock"):
            return False
    except Busy:
        return True


def _root(path, create):
    if path.is_symlink() or path.absolute() != path.resolve():
        raise InstallationError("Choose a dedicated local directory without links.")
    if create:
        path.mkdir(mode=0o700, exist_ok=True)
    if not path.is_dir() or (os.name == "posix" and (
            path.stat().st_mode & 0o077 or path.stat().st_uid != os.geteuid())):
        raise InstallationError("Use a private installation directory owned by the operator.")
    identity = path / "installation.json"
    if (path / JOURNAL).exists() or (path / JOURNAL).is_symlink():
        raise InstallationError("Confirmed removal is pending. Use scan-remnants or uninstall --resume.")
    if create and not any(path.iterdir()):
        _write(identity, new_marker(path, uuid4().hex))
    if not identity.is_file() or identity.is_symlink():
        raise InstallationError("Unknown directory. Select an empty private installation root.")
    owner = read(identity)
    if set(owner) not in ({"craft"}, {"craft", "root", "locks"}):
        raise InstallationError("Unrecognized installation marker.")
    _id(owner["craft"])
    for entry in path.iterdir():
        if entry.is_symlink() or entry.resolve() != entry.absolute():
            raise InstallationError("Installation entries must not be links.")
    return path.resolve()


def _id(value):
    if not isinstance(value, str) or not re.fullmatch("[0-9a-f]{32}", value):
        raise InstallationError("Invalid installation record. Inspect the protected state.")
    return value


def _slot(root, key):
    directory = root / ("slot-" + _id(key))
    if (directory.is_symlink() or directory.resolve() != directory
            or read(directory / "owner.json") != dict(read(root / "installation.json"), slot=key)):
        raise InstallationError("Installation slot ownership could not be verified.")
    return directory


def _validate_state(root, state):
    if (not isinstance(state, dict)
            or set(state) != {"schema", "generation", "probe", "current", "previous"}
            or type(state["schema"]) is not int or state["schema"] != 1
            or type(state["probe"]) is not bool or not state["current"]
            or type(state["generation"]) is not int or state["generation"] < 1
            or (state["generation"] == 1) != (state["previous"] is None)):
        raise InstallationError("Invalid installation state. Check its version.")
    for record in [state["current"], state["previous"]]:
        if record is None:
            continue
        if (not isinstance(record, dict) or set(record) != {"slot", "config", "receipt"}
                or not isinstance(record["config"], dict)
                or not record["config"].get("services")):
            raise InstallationError("Incomplete installation record. Preserve both slots.")
        slot = _slot(root, record["slot"])
        if record["receipt"] != _digest(read(slot / "receipt.json")):
            raise InstallationError("Package receipt changed. Preserve both slots.")


def _confirmation(state):
    return {"generation": state["generation"], "digest": _digest(state)}


def _state(root):
    state = read(root / "state.json")
    if read(root / "confirmed.json") != _confirmation(state):
        raise InstallationError("Unconfirmed configuration. Review the saved generation.")
    _validate_state(root, state)
    return state


def _unchanged(root, old):
    if old is None:
        if not (root / "state.json").exists() and not (root / "confirmed.json").exists():
            return
    elif _state(root) == old:
        return
    raise InstallationError("Installation changed. Reconcile before continuing.")


def _commit(root, old, candidate):
    _unchanged(root, old)
    _validate_state(root, candidate)
    _replace(root / "state.json", candidate)
    try:
        _replace(root / "confirmed.json", _confirmation(candidate))
    except Exception:
        if old is None:
            (root / "state.json").unlink()
        else:
            _replace(root / "state.json", old)
        raise


def _transaction(root, state, building=None, candidate=None):
    before = state and state["previous"]
    _replace(root / "staging.json", {
        "from": _digest(state), "to": _digest(candidate) if candidate else None,
        "building": building, "retiring": before and before["slot"],
    })


def _collect(root, *, verify_removal=None):
    # Delete only the failed candidate or the explicitly superseded predecessor.
    staging = root / "staging.json"
    state = _state(root) if (root / "state.json").exists() else None
    if not state and (root / "confirmed.json").exists():
        raise InstallationError("State missing. Preserve existing slots for review.")
    if not staging.exists():
        if not state and any(root.glob("slot-*")):
            raise InstallationError("State missing. Preserve existing slots for review.")
        return
    journal = read(staging)
    if journal["from"] == _digest(state):
        key = journal["building"]
    elif state and journal["to"] == _digest(state):
        key = journal["retiring"]
    else:
        raise InstallationError("Unresolved installation. Preserve both generations.")
    keep = {r["slot"] for r in (state["current"], state["previous"]) if r} if state else set()
    if key and key not in keep and (root / ("slot-" + _id(key))).exists():
        slot = _slot(root, key)
        if verify_removal is not None:
            verify_removal()
        shutil.rmtree(slot)
    if verify_removal is not None:
        verify_removal()
    staging.unlink(missing_ok=True)


def migrate(config):
    """Upgrade the explicit, single-listener schema without inserting defaults."""
    if type(config) is dict and type(config.get("schema")) is int and config["schema"] == 0:
        if (not config.keys() >= {"bind", "port"}
                or config.keys() - {"schema", "bind", "port", "external_url",
                                    "trusted_proxy", "modules"}):
            raise InstallationError("Incomplete legacy configuration. Specify bind and port.")
        config = config.copy()
        config["schema"] = 1
        config["services"] = [{"name": "portal", "bind": config.pop("bind"),
                               "port": config.pop("port")}]
    return config


def _validate(root, record, probe, confirmed):
    slot = _slot(root, record["slot"])
    receipt = read(slot / "receipt.json")
    config = inspect_config(slot, migrate(record["config"]), receipt["versions"])
    if len(json.dumps(config)) + 1 > 65536:
        raise InstallationError("Portal configuration exceeds 64 KiB.")
    if "trusted_proxy" in config and not confirmed:
        raise InstallationError("Review the external URL and direct peer. Use --confirm-proxy.")
    modules = config.get("modules", [])
    if "archive" in modules:
        raise InstallationError("Archive has no installable runtime. Remove it from the plan.")
    if "knowledge" in modules and "craft-knowledge" not in receipt["manifest"]["commits"]:
        raise InstallationError("Add the approved knowledge package and its commit.")
    endpoint = _portal(config)
    if endpoint.get("network", "host") != "host":
        raise InstallationError("Run the installer inside the portal's own network using host.")
    if probe and not ip_address(endpoint["bind"]).is_loopback:
        raise InstallationError("A synthetic probe requires a loopback portal.")
    if config.get("lan_http_acknowledged") is True:
        print(json.dumps({"warning": "LAN HTTP is unencrypted. Others on the network can read "
                                     "or change credentials, sessions and content. "
                                     "Keep this listener off the Internet."}),
              file=sys.stderr, flush=True)
    return dict(record, config=config)


def _portal(config):
    return next(s for s in config["services"] if s["name"] == "portal")


def _diagnosis(endpoint):
    address = ip_address(endpoint["bind"])
    port = endpoint["port"]
    return (f"portal IPv{address.version} port {port}: startup or health check failed. "
            "Check runtime settings and local binding or select another port.")


def _health(worker, endpoint, config=None):
    host, port = endpoint["bind"], endpoint["port"]
    tls = (config or {}).get("tls")
    authority = f"[{host}]" if ":" in host else host
    if port != (443 if tls else 80):
        authority += f":{port}"
    with closing(HTTPConnection(host, port, timeout=5, source_address=(host, 0))) as client:
        if tls:
            # Bootstrap runs without site packages. Match the gateway's local
            # probe and authenticate the configured name without a DNS lookup.
            context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            context.minimum_version = ssl.TLSVersion.TLSv1_2
            context.verify_flags |= ssl.VERIFY_X509_PARTIAL_CHAIN
            context.hostname_checks_common_name = False
            try:
                context.load_verify_locations(cafile=tls["certfile"])
                client.connect()
                client.sock = context.wrap_socket(
                    client.sock, server_hostname=urlsplit(config["external_url"]).hostname)
            except (OSError, ValueError):
                raise InstallationError(_diagnosis(endpoint)) from None
        client.request("GET", "/health", headers={"Host": authority})
        with client.getresponse() as response:
            if (response.status != 200 or json.loads(response.read(256)) != {"ready": True}
                    or worker.poll() is not None):
                raise InstallationError(_diagnosis(endpoint))


def _close(worker):
    if worker is None:
        return
    try:
        worker.stdin.close()
        try:
            worker.wait(timeout=15)
        except subprocess.TimeoutExpired:
            worker.kill()
            worker.wait()
    finally:
        worker.stdout.close()


def _start(root, record, probe, *, keep_config=False):
    config = record["config"]
    endpoint = _portal(config)
    slot = _slot(root, record["slot"])
    inspect_config(slot, config)
    path = root / "worker.json"
    _replace(path, config)
    command = [interpreter(slot), "-I", "-B", "-m", "craft_app", "portal",
               "--config", path, "--supervised"]
    if probe:
        command.append("--probe")
    worker = subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              stderr=subprocess.DEVNULL, creationflags=_child_flags())
    ready = queue.Queue()

    def listen():
        ready.put(worker.stdout.readline(256))

    reader = threading.Thread(target=listen, daemon=True)
    try:
        reader.start()
        if json.loads(ready.get(timeout=60)) != {"ready": True}:
            raise InstallationError(_diagnosis(endpoint))
        _health(worker, endpoint, config)
        if not keep_config:
            _retry_access(path.unlink)
        return worker
    except BaseException as exc:
        _close(worker)
        if isinstance(exc, Exception):
            raise InstallationError(_diagnosis(endpoint)) from None
        raise
    finally:
        if reader.ident is not None:
            reader.join()


def _safe_error(exc):
    if isinstance(exc, InstallationError):
        return str(exc)
    return "Operation unavailable. Check files, permissions, configuration and wheel inventory."


def _plan_binding(gate):
    settings = [os.environ.get(name) for name in
                ("CRAFT_HOST", "CRAFT_DB", "CRAFT_DB_ID", "CRAFT_AUTH_DB", "CRAFT_AUTH_DB_ID")]
    info = gate.path.lstat()
    if (not all(settings) or str(gate.path) != os.environ.get("CRAFT_MAINTENANCE_GATE")
            or gate.path != gate.path.resolve() or not gate.path.is_file() or not info.st_ino):
        raise InstallationError("The supervisor SQL configuration could not be confirmed.")
    return _digest([str(gate.path), info.st_dev, info.st_ino, settings, os.environ.get("CRAFT_PORT", "1433")])


class Supervisor:
    """The only component allowed to stop the portal it started."""

    def __init__(self, root, plan_instance=None):
        self.root = root
        self.worker = None
        self.loaded = None
        self.plan_instance = plan_instance
        self.session = uuid4().hex if plan_instance else None
        self.binding = None

    def enable_plan(self, state):
        if self.plan_instance is None:
            return
        from ._maintenance_gate import MaintenanceGate

        if state["probe"]:
            raise InstallationError("A synthetic probe cannot supervise a live SQL update plan.")
        path = os.environ.get("CRAFT_MAINTENANCE_GATE")
        if not path:
            raise InstallationError("A coordinated supervisor requires its configured maintenance gate.")
        self.gate = MaintenanceGate(path)
        self.binding = _plan_binding(self.gate)

    @contextmanager
    def _plan(self, message):
        request = message["plan"]
        allowed = (None, self.session) if message["action"] == "status" else (self.session,)
        if (self.binding is None or request["instance"] != self.plan_instance
                or request["session"] not in allowed or request["binding"] != self.binding
                or _plan_binding(self.gate) != self.binding):
            raise InstallationError("The running supervisor does not match the SQL update plan.")
        from .update_plan import PlanError

        try:
            with _lock(self.root / "control.lock", existing=True):
                raise InstallationError("The SQL update requires its installer control lock.")
        except Busy:
            pass
        try:
            with self.gate._held(request["key"], request["fingerprint"]) as evidence:
                marker = evidence.get(self.plan_instance) if evidence and len(evidence) == 1 else None
                if (not marker or _plan_binding(self.gate) != self.binding
                        or marker["catalog"] != os.environ["CRAFT_DB_ID"]
                        or marker["authority"] != os.environ["CRAFT_AUTH_DB_ID"]):
                    raise InstallationError("The supervisor requires its sealed SQL maintenance boundary.")
                yield
        except PlanError:
            raise InstallationError("The supervisor requires its sealed SQL maintenance boundary.") from None

    def _plan_operation(self, state, message):
        with self._plan(message):
            if message["action"] == "status":
                config = state["current"]["config"]
                _health(self.worker, _portal(config), config)
            elif message["action"] == "plan-switch":
                from ._installer_uninstall import _mounts, _slot as verify_slot

                candidate = message["planned_candidate"]
                _validate_state(self.root, candidate)
                if (candidate["generation"] != state["generation"] + 1 or candidate["probe"]
                        or candidate["previous"] != state["current"]
                        or candidate["current"]["config"] != state["current"]["config"]):
                    raise InstallationError("The SQL update may only switch the installed package.")
                verify_slot(self.root, _slot(self.root, candidate["current"]["slot"]),
                            read(self.root / "installation.json"), _mounts())
                self.switch(state, candidate)
            else:
                raise InstallationError("Unsupported SQL update plan request.")

    def close(self):
        _close(self.worker)
        self.worker = None

    def load(self, state):
        _unchanged(self.root, state)
        record = state["current"]
        checked = _validate(self.root, record, state["probe"], True)
        if checked != record:
            raise InstallationError("Configuration changed. Review and apply it explicitly.")
        self.worker = _start(self.root, record, state["probe"])
        self.loaded = state

    def switch(self, state, candidate, *, verify_candidate=None):
        _unchanged(self.root, state)
        was_live = self.worker is not None
        if was_live:
            current = _portal(state["current"]["config"])
            proposed = candidate["current"]
            endpoint = _portal(proposed["config"])
            if (current["bind"], current["port"]) != (endpoint["bind"], endpoint["port"]):
                inspect_config(_slot(self.root, proposed["slot"]), proposed["config"])
        self.close()
        try:
            if verify_candidate is None:
                self.worker = _start(self.root, candidate["current"], candidate["probe"])
            else:
                verify_candidate(candidate, started=False)
                self.worker = _start(self.root, candidate["current"], candidate["probe"], keep_config=True)
                verify_candidate(candidate, started=True)
            _commit(self.root, state, candidate)
            self.loaded = candidate
        except Exception as exc:
            self.close()
            if was_live:
                try:
                    self.load(state)
                except Exception:
                    raise InstallationError(_safe_error(exc) + " Previous start also failed. "
                                            "Review its binding and restart manually.") from None
                raise InstallationError(_safe_error(exc) + " Previous service restored.") from None
            raise

    def run(self, stopping):
        print(json.dumps({"ready": True}), flush=True)
        request = self.root / "request.json"
        while not stopping.wait(0.1):
            if self.worker is None or self.worker.poll() is not None:
                raise InstallationError("Worker unavailable. Check the installation and restart.")
            if not request.exists():
                continue
            message = read(request)
            reply = {"id": message["id"], "craft": read(self.root / "installation.json")["craft"]}
            stop = False
            try:
                state = _state(self.root)
                if state != self.loaded or state["generation"] != message["generation"]:
                    raise InstallationError("Stale operation. Inspect current status.")
                if "plan" in message:
                    self._plan_operation(state, message)
                    reply["plan_session"] = self.session
                elif message["action"] == "stop":
                    self.close()
                    stop = True
                elif message["action"] == "status":
                    config = state["current"]["config"]
                    _health(self.worker, _portal(config), config)
                elif message["action"] in {"update", "configure", "restart", "rollback"}:
                    self.switch(state, message["candidate"])
                else:
                    raise InstallationError("Unsupported supervisor request.")
            except Exception as exc:
                reply["error"] = _safe_error(exc)
            _replace(self.root / "reply.json", reply)
            _retry_access(request.unlink)
            if stop:
                return


def _send(root, action, state, candidate, *, plan=None):
    request = root / "request.json"
    reply = root / "reply.json"
    nonce = uuid4().hex
    message = {"id": nonce, "action": action, "candidate": candidate, "generation": state["generation"]}
    if plan is not None:
        # A legacy supervisor sees only an ordinary status request or an
        # invalid switch candidate. It cannot consume a planned package.
        message.update(plan=plan, candidate=None, planned_candidate=candidate)
    _replace(request, message)
    end = time.monotonic() + (15 if plan is not None and action == "status" else 360)
    while request.exists():
        if (time.monotonic() > end or not _running(root)) and request.exists():
            raise InstallationError("Unconfirmed operation. Check supervisor and status before retrying.")
        time.sleep(0.1)
    result = read(reply)
    if result["id"] != nonce or ("craft" in result and
            result["craft"] != read(root / "installation.json")["craft"]):
        raise InstallationError("Unconfirmed reply. Reconcile current status.")
    if "error" in result:
        raise InstallationError(result["error"])
    if plan is not None:
        session = result.get("plan_session")
        if (result.get("craft") != read(root / "installation.json")["craft"] or not _running(root)
                or plan["session"] is not None and session != plan["session"]):
            raise InstallationError("The SQL update supervisor could not be confirmed.")
        return _id(session)


def _candidate(root, state, args):
    previous = state["current"] if state else None
    probe = state["probe"] if state else args.probe
    record = previous
    if args.action == "rollback":
        record = state["previous"]
        if not record:
            raise InstallationError("No previous generation is available.")
    if args.action in {"install", "update"}:
        key = uuid4().hex
        slot = root / ("slot-" + key)
        _transaction(root, state, building=key)
        slot.mkdir(mode=0o700)
        _write(slot / "owner.json", dict(read(root / "installation.json"), slot=key))
        receipt = provision(slot, args.wheelhouse, args.manifest)
        _write(slot / "receipt.json", receipt)
        record = dict(record or {}, slot=key, receipt=_digest(receipt))
    if getattr(args, "config", None):
        config = args.config if isinstance(args.config, dict) else read(args.config)
        record = dict(record, config=config)
    confirmed = args.action == "restart" or getattr(args, "confirm_proxy", False)
    if args.action == "update" and not args.config:
        confirmed = True
    checked = _validate(root, record, probe, confirmed)
    if not getattr(args, "config", None) and checked["config"] != record["config"]:
        raise InstallationError("Validator changed the saved plan. Review the settings "
                                "and use configure or update with explicit --config.")
    record = checked
    if args.action in {"install", "update"}:
        receipt = seal_slot(root, slot, receipt, _write)
        _replace(slot / "receipt.json", receipt)
        record = dict(record, receipt=_digest(receipt))
    if args.action == "restart":
        return state
    return {"schema": 1, "probe": probe, "generation": state["generation"] + 1 if state else 1,
            "current": record, "previous": previous}


def _summary(root, state, running):
    record = state["current"]
    receipt = read(_slot(root, record["slot"]) / "receipt.json")
    config = record["config"]
    return {
        "running": running, "probe": state["probe"], "generation": state["generation"],
        "release": receipt["manifest"]["release"], "commits": receipt["manifest"]["commits"],
        "versions": receipt["versions"], "proxy": "trusted_proxy" in config,
        "tls": "tls" in config, "lan_http": config.get("lan_http_acknowledged") is True,
        "modules": config.get("modules", []),
        "bindings": [{"service": "portal" if item["name"] == "portal" else f"service #{index}",
                      "family": ip_address(item["bind"]).version, "port": item["port"],
                      "scope": "loopback" if ip_address(item["bind"]).is_loopback else "private",
                      "isolated": item.get("network", "host") != "host",
                      "publication": item.get("publish", {}).get("port")}
                     for index, item in enumerate(config["services"], 1)],
    }


def _control(root, args, supervisor, *, plan=None, verify_candidate=None, verify_cleanup=None):
    # Local setup starts from an empty root with both installer locks held.
    running = _running(root) if verify_cleanup is None else False
    pending = root / "request.json"
    if plan is not None and (not running or args.action != "update"):
        raise InstallationError("The SQL update requires its running supervisor.")
    if not running and verify_cleanup is None:
        pending.unlink(missing_ok=True)
        (root / "worker.json").unlink(missing_ok=True)
    if pending.exists():
        raise InstallationError("A previous operation is still pending. Reconcile first.")
    installed = (root / "state.json").exists()
    if installed == (args.action == "install"):
        raise InstallationError("Use install for a new root and update for an existing installation.")
    state = _state(root) if installed else None
    if verify_cleanup is None:
        _collect(root)
    try:
        if args.action == "export":
            _write(args.config, state["current"]["config"])
        elif args.action == "status":
            if running:
                _send(root, "status", state, None)
        elif args.action == "stop":
            if not running:
                raise InstallationError("No managed supervisor is running.")
            _send(root, "stop", state, None)
            running = False
        else:
            if args.action == "restart" and not running:
                raise InstallationError("Use serve to start the stopped installation.")
            candidate = _candidate(root, state, args)
            _unchanged(root, state)
            building = candidate["current"]["slot"] if args.action in {"install", "update"} else None
            _transaction(root, state, building, candidate)
            if plan is not None:
                _send(root, "plan-switch", state, candidate, plan=plan)
            elif running:
                _send(root, args.action, state, candidate)
            else:
                supervisor.switch(state, candidate, verify_candidate=verify_candidate)
                supervisor.close()
            state = _state(root)
            if state != candidate:
                raise InstallationError("Unexpected generation. Inspect current status.")
        return _summary(root, state, running)
    finally:
        if verify_cleanup is not None:
            supervisor.close()
            verify_cleanup()
        if not pending.exists():
            if verify_cleanup is None:
                (root / "worker.json").unlink(missing_ok=True)
                _collect(root)
            else:
                _collect(root, verify_removal=verify_cleanup)
                verify_cleanup()
                (root / "worker.json").unlink(missing_ok=True)


def execute(args):
    if args.action == "preflight":
        from ._installer_preflight import preflight

        return preflight(args.wheelhouse, args.manifest)
    if args.action in {"uninstall", "scan-remnants"}:
        return _uninstall(args, _lock, _write)
    root = _root(args.root, args.action == "install")
    existing_locks = "locks" in read(root / "installation.json")
    if args.action == "install-component" and not existing_locks:
        raise InstallationError("Install optional components in a verified installer root.")
    supervisor = Supervisor(root, getattr(args, "plan_instance", None))
    try:
        if args.action != "serve":
            with _lock(root / "control.lock", existing=existing_locks):
                if (root / JOURNAL).exists():
                    raise InstallationError("Confirmed removal is pending. Use uninstall --resume.")
                if args.action == "install-component":
                    return install_component(root, args.component, args.package, _write)
                return _control(root, args, supervisor)
        stopping = threading.Event()
        if threading.current_thread() is threading.main_thread():
            signal.signal(signal.SIGTERM, lambda *_: stopping.set())
        with ExitStack() as lifetime:
            try:
                with _lock(root / "control.lock", existing=existing_locks):
                    if (root / JOURNAL).exists():
                        raise InstallationError("Confirmed removal is pending. Use uninstall --resume.")
                    lifetime.enter_context(_lock(root / "server.lock", existing=existing_locks))
                    (root / "request.json").unlink(missing_ok=True)
                    state = _state(root)
                    _collect(root)
                    supervisor.enable_plan(state)
                    supervisor.load(state)
                supervisor.run(stopping)
            finally:
                supervisor.close()
    finally:
        supervisor.close()


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        self.exit(2, "Invalid installer arguments. See --help.\n")


def main():
    parser = _Parser(description=__doc__, allow_abbrev=False)
    commands = parser.add_subparsers(dest="action", required=True)
    for name in ("preflight", "install", "install-component", "update", "configure", "export", "serve", "restart",
                 "rollback", "status", "stop", "uninstall", "scan-remnants"):
        command = commands.add_parser(name, allow_abbrev=False)
        if name != "preflight":
            command.add_argument("--root", required=True, type=Path)
        if name == "serve":
            command.add_argument("--plan-instance", help="explicit instance for coordinated SQL package updates")
        if name in {"preflight", "install", "update"}:
            command.add_argument("--wheelhouse", required=True, type=Path)
            command.add_argument("--manifest", required=True, type=Path)
        if name in {"install", "update", "configure", "export"}:
            command.add_argument("--config", type=Path, required=name != "update")
        if name == "install":
            command.add_argument("--probe", action="store_true")
        if name == "install-component":
            command.add_argument("--component", choices=MANAGED_DATA, required=True)
            command.add_argument("--package", type=Path, required=True,
                                 help="approved extracted portable bundle")
        if name in {"install", "update", "configure", "rollback"}:
            command.add_argument("--confirm-proxy", action="store_true")
        if name == "uninstall":
            command.add_argument("--all", action="store_true", help="select all installer-owned resources")
            command.add_argument("--component", choices=COMPONENTS, action="append", default=[])
            command.add_argument("--data", choices=DATA, action="append", default=[],
                                 help="review a separate data selection")
            command.add_argument("--confirm", metavar="PREVIEW_TOKEN")
            command.add_argument("--confirm-exclusive-use", action="store_true")
            command.add_argument("--resume", action="store_true", help="resume a journaled removal")
    try:
        result = execute(parser.parse_args())
        if result is not None:
            print(json.dumps(result, sort_keys=True))
            if result.get("status") == "blocked":
                return 1
    except KeyboardInterrupt:
        return 130
    except Exception as exc:
        print(json.dumps({"error": _safe_error(exc)}), file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
