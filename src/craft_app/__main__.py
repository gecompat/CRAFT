"""Start a local portal or stdio client session with operator-supplied settings."""
import argparse
import os
from pathlib import Path
import sys

import pymssql

from craft_shared.embeddings import Embedder
from . import portal, mcp
from .service import Catalog, Rights, digest
from .store import Store
from .pool import SqlGovernor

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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("transport", choices=("mcp", "portal"))
    parser.add_argument("--knowledge", action="store_true",
                        help="Also serve a configured knowledge store and context")
    args = parser.parse_args()
    token = os.environ["CRAFT_TOKEN"]
    auth = Rights(database(os.environ["CRAFT_AUTH_DB"]))
    auth.check(token)
    catalog = Catalog(database(os.environ["CRAFT_DB"]), auth,
                      os.environ["CRAFT_SOURCE"], load_model(),
                      SqlGovernor(connection_factory(os.environ["CRAFT_AUTH_DB"])))
    if args.knowledge:
        catalog = knowledge_service(catalog)
    if args.transport == "mcp":
        mcp.run(catalog, token)
    else:
        with portal.serve(catalog, token) as server:
            print("Local portal http://127.0.0.1:%d" % server.server_port, flush=True)
            server.serve_forever()


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        sys.exit("Session unavailable: " + type(error).__name__)
