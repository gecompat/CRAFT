"""Start a local portal or stdio client session with operator-supplied settings."""
import argparse
from ipaddress import ip_address
import os
from pathlib import Path
import sys
from threading import Thread

import pymssql

from craft_shared.embeddings import Embedder
from craft_shared.network import NetworkError
from . import gateway, portal, mcp
from .service import Catalog, Rights, digest
from .store import Store
from .pool import model_governor


MAINTENANCE_READINESS = "sealed-sql-v1"

MODEL = {"model.onnx": "ca456c06b3a9505ddfd9131408916dd79290368331e7d76bb621f1cba6bc8665",
         "tokenizer.json": "0b44a9d7b51c3c62626640cda0e2c2f70fdacdc25bbbd68038369d14ebdf4c39"}


def load_model():
    root = Path(os.environ["CRAFT_MODEL"])
    for name, expected in MODEL.items():
        if digest((root / name).read_bytes()) != expected:
            raise ValueError("Unexpected local model artifact")
    return Embedder(root)


def connection_factory(name):
    def connect():
        return pymssql.connect(server=os.environ["CRAFT_HOST"],
                               port=os.environ.get("CRAFT_PORT", "1433"),
                               user=os.environ["CRAFT_USER"], password=os.environ["CRAFT_PASSWORD"],
                               database=name, charset="UTF-8", login_timeout=10, timeout=30)
    return connect


def database(name):
    """Provision a SQL store for explicit setup and operator tools."""
    return Store(connection_factory(name))


def knowledge_service(catalog):
    """Only an explicit operator request may attach a pre-existing store."""
    from craft_knowledge.store import Store as KnowledgeStore
    from .knowledge import KnowledgeService

    path = Path(os.environ["CRAFT_KNOWLEDGE_DB"]).resolve(strict=True)
    witness = Path(os.environ["CRAFT_KNOWLEDGE_WITNESS"]).resolve(strict=True)
    if not path.is_file() or not witness.is_file() or path.samefile(witness):
        raise ValueError("A separate live knowledge witness is required")
    return KnowledgeService(catalog, KnowledgeStore.open(path, witness),
                            os.environ["CRAFT_DOMAIN"], os.environ["CRAFT_CUSTOMER"])


def _open_authority():
    authority_name = os.environ["CRAFT_AUTH_DB"]
    connect_authority = connection_factory(authority_name)
    auth_store = Store.open(connect_authority, database=authority_name,
                            store_id=os.environ["CRAFT_AUTH_DB_ID"], role="authority")
    return Rights(auth_store), connect_authority


def _session(knowledge, *, authenticate=None):
    token = os.environ["CRAFT_TOKEN"] if authenticate is None else None
    catalog_name = os.environ["CRAFT_DB"]
    catalog_id = os.environ["CRAFT_DB_ID"]
    if catalog_name == os.environ["CRAFT_AUTH_DB"]:
        raise ValueError("Separate SQL databases required")
    auth, connect_authority = _open_authority()
    auth_store = auth.store
    gate = None
    if "CRAFT_MAINTENANCE_GATE" in os.environ:
        from .update_plan_live import MaintenanceGate
        gate = MaintenanceGate(os.environ["CRAFT_MAINTENANCE_GATE"])
    catalog_store = Store.open(connection_factory(catalog_name), database=catalog_name,
                               store_id=catalog_id, role="catalog", gate=gate)
    if catalog_store._identity == auth_store._identity:
        raise ValueError("Separate SQL store identities required")
    if authenticate is None:
        auth.check(token)
    governor = model_governor(connect_authority, verify=auth_store._verify_connection,
                              mode=os.environ.get("CRAFT_MODEL_POOL", "legacy"))
    catalog = Catalog(catalog_store, auth,
                      os.environ["CRAFT_SOURCE"], load_model(), governor)
    if knowledge:
        catalog = knowledge_service(catalog)
    if authenticate is not None:
        token = authenticate(auth)
    return catalog, token


def _probe(knowledge):
    """Isolate a package check from all operator settings and persistent data."""
    rights = Rights(Store())
    rights.change("reader", [])
    token = rights.issue("reader")
    catalog = Catalog(Store(), rights, Path(__file__).parent)
    if knowledge:
        from craft_knowledge.core import Knowledge
        from craft_knowledge.store import Store as KnowledgeStore
        from .knowledge import KnowledgeService, bind_authority

        store = KnowledgeStore()
        bind_authority(store, rights.session(token)[2])
        Knowledge(store).grant("reader", "example", "sample", "read")
        catalog = KnowledgeService(catalog, store, "example", "sample")
    return catalog, token


def _configured(server, supervised):
    worker = Thread(target=server.serve_forever, args=(0.05,))
    worker.start()
    try:
        gateway.check_listener(server)
        print('{"ready":true}', flush=True)
        if supervised:
            while sys.stdin.buffer.read(1):
                pass
        else:
            while worker.is_alive():
                worker.join(0.5)
    finally:
        server.shutdown()
        worker.join()


def _run_local_client(transport, catalog, token):
    if transport == "mcp":
        mcp.run(catalog, token)
    else:
        with portal.serve(catalog, token, local_sign_out=True) as server:
            print("Local portal http://127.0.0.1:%d" % server.server_port, flush=True)
            server.serve_forever()


def main():
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("transport", choices=("mcp", "portal"))
    parser.add_argument("--knowledge", action="store_true",
                        help="Also serve a configured knowledge store and context")
    parser.add_argument("--config", type=Path, help="Portal network configuration")
    parser.add_argument("--supervised", action="store_true", help="Stop at end of standard input")
    parser.add_argument("--probe", action="store_true", help="Isolated package check only")
    args = parser.parse_args()
    if args.config is not None:
        if args.transport != "portal" or args.knowledge:
            parser.error("Use --config with portal and select modules only in the file.")
        config = gateway.load_config(args.config)
        address, _ = gateway.endpoint(config)
        knowledge = "knowledge" in config.get("modules", ())
        if args.probe:
            if not args.supervised or not ip_address(address).is_loopback:
                parser.error("A package probe requires supervision and loopback.")
            catalog, token = _probe(knowledge)
        else:
            catalog, token = _session(knowledge)
        with portal.serve(catalog, token, config=config, supervised_startup=args.supervised and not args.probe) as server:
            _configured(server, args.supervised)
        return
    if args.supervised or args.probe:
        parser.error("Supervision and package probes require a configured portal.")
    catalog, token = _session(args.knowledge)
    _run_local_client(args.transport, catalog, token)


if __name__ == "__main__":
    try:
        main()
    except NetworkError as error:
        sys.exit(str(error))
    except Exception as error:
        sys.exit("Session unavailable: " + type(error).__name__)
