"""Reproduce the two-user search and recovery pilot in three empty test databases."""
import argparse
from contextlib import contextmanager
import json
import os
from pathlib import Path
import secrets
import shutil
import sys
import tempfile
import time
import uuid

from .__main__ import load_model, database, connection_factory
from .pool import SqlGovernor, check_pool
from .positions import monthly_totals
from .clients_check import verify
from .fixtures import write_fixtures
from .load_check import measure, _http, _mcp
from .service import Catalog, Rights, similarity
from .store import Store
from craft_shared.documents import contains_phrase
from craft_shared.policy import Limits


def require(ok, label):
    if not ok:
        raise AssertionError(label)


@contextmanager
def rejected(error):
    try:
        yield
    except error:
        return
    raise AssertionError("Expected " + error.__name__)


def run(work, windows):
    command = [sys.executable, "-B", "-m", "craft_app", "mcp"]
    source = work / "source"
    write_fixtures(source)
    env = dict(os.environ, CRAFT_SOURCE=str(source))
    stores = [database(env[k]) for k in ("CRAFT_DB", "CRAFT_AUTH_DB", "CRAFT_RECOVERY")]
    require(all(x.load() == (0, {}) for x in stores), "Use fresh dedicated stores")
    db, directory, recovery = stores
    env.update(CRAFT_DB_ID=db._identity, CRAFT_AUTH_DB_ID=directory._identity)
    auth = Rights(directory)
    both = ["Nord", "Süd"]
    auth.change("U", both)
    auth.change("V", ["Süd"])
    tokens = {x: auth.issue(x) for x in ("U", "V")}
    u, v = tokens.values()
    connect = connection_factory(env["CRAFT_AUTH_DB"])
    service = Catalog(db, auth, source, governor=SqlGovernor(connect))
    with rejected(ValueError):
        service.ingest("Nord", "nord.pdf")
    service.model = load_model()
    service.available = {"A", "B"}
    report = {"run": work.name}
    print("Indexing the mixed PDF", flush=True)
    service.ingest("Nord", "nord.pdf")
    before = service.stats.copy()
    service.ingest("Nord", "nord.pdf")
    require(before == service.stats and before["ocr"] == 1, "Reuse")
    require(service.preview("B")["affected"] == ["Nord"], "Preview")

    def abort_switch(step):
        if step == "switch":
            raise InterruptedError()
    service.checkpoint = abort_switch
    with rejected(InterruptedError):
        service.switch("B")
    require(service.preview("A")["previous"] == "A", "Interrupted switch")
    service.checkpoint = lambda _: None
    service.switch("B")
    service.ingest("Süd", "sued.pdf")
    original = db.load()[1]
    nord = original["items"]["Nord"]
    south = original["items"]["Süd"]
    rows = nord["pages"][0]["blocks"]
    require(monthly_totals(rows)["sum"] == "1610.00", "Incorrect row total")
    require(monthly_totals(rows, month="Februar", minimum=500)["count"] == 0,
            "Unrelated values were combined")
    with rejected(ValueError):
        similarity(nord["pages"][0]["embedding"], south["pages"][0]["embedding"])
    hits = service.search(u, "Einlassventil", "semantic")["hits"]
    require({h["document"] for h in hits} == set(both), "Parallel profiles")
    service.available.remove("A")
    limited = service.search(u, "Einlassventil", "semantic")
    require(limited["partial"] and {h["document"] for h in limited["hits"]} == {"Süd"},
            "Profile failure")
    service.allowed_profiles.remove("A")
    service.available.add("A")
    denied = service.search(u, "Einlassventil", "semantic")
    require(denied["partial"] and {h["document"] for h in denied["hits"]} == {"Süd"},
            "Technical recovery bypassed a restriction")
    service.allowed_profiles.add("A")
    limits = service.limits
    service.limits += (Limits(frozenset(), 512),)
    with rejected(PermissionError):
        service.search(u, "Einlassventil", "semantic")
    service.limits = limits
    require(not service.search(u, "Einlassventil", "semantic")["partial"], "Recovery")
    report["index"] = dict(service.stats)
    usage = service.usage[-1]
    require(len({x["attempt_id"] for x in usage["calls"]}) == 3 and
            usage["tokens"] is None and usage["cost"] is None, "Request accounting")
    report["query_attempts"] = len(usage["calls"])
    phrase = "Ventilprüfung erfolgreich"
    joined = " ".join(rows)
    require(not contains_phrase(["Ventilprüfung", "", "erfolgreich"], phrase),
            "Phrase crossed a hidden block")
    for kind, blocks in (("ordered", rows), ("materialized", [joined])):
        start = time.perf_counter()
        for _ in range(100):
            require(contains_phrase(blocks, phrase), "Phrase lookup")
        report[kind] = {"seconds_100": time.perf_counter() - start,
                        "extra_text_bytes": 0 if kind == "ordered" else len(joined.encode())}
    print("Testing HTTP and MCP", flush=True)
    report["clients"] = verify(service, tokens, command, env, browser=windows)
    print("Testing permission changes", flush=True)
    anchor = nord["pages"][1]["anchor"]
    key = secrets.token_bytes(32)
    snapshot = work / "export"
    for barrier in ["between_branches", "before_model", "before_output"]:
        auth.change("V", both)
        require(service.open(v, anchor)["page"] == 2, "Temporary grant")
        if barrier == "before_output":
            service.export(snapshot, key)

        for before, after in ((both, ["Süd"]), (["Süd"], both)):
            changed = []

            def switch(step):
                if step == barrier and not changed:
                    auth.change("V", after)
                    changed.append(step)

            service.checkpoint = switch
            try:
                running = service.search(v, "Einlassventil")
            finally:
                service.checkpoint = lambda _: None
            require(changed == [barrier], "Expected request boundary")
            require({h["document"] for h in running["hits"]} == set(before), "Active request changed")
            require(bool(service.search(v, "NORD-417", "exact")["hits"]) == ("Nord" in after),
                    "Next search used a stale grant")
            if "Nord" not in after:
                with rejected(PermissionError):
                    service.open(v, anchor)
    report["request_scope"] = "passed"
    # Keep both channels alive across a grant reduction and a regrant.
    with _http(service, v) as http, _mcp(command, env, v) as mcp:
        for search in (http, mcp):
            require({h["document"] for h in search()["hits"]} == set(both), "Initial scope")
        for before, after in ((both, ["Süd"]), (["Süd"], both)):
            service.checkpoint = lambda step: auth.change("V", after) if step == "before_output" else None
            try:
                require({h["document"] for h in http()["hits"]} == set(before), "Active HTTP request")
            finally:
                service.checkpoint = lambda _: None
            for search in (http, mcp):
                require({h["document"] for h in search()["hits"]} == set(after), "Stale channel")
    auth.change("V", ["Süd"])
    report["live_channels"] = "passed"
    if windows:
        return report
    print("Testing load and resumability", flush=True)
    report["capacity"] = check_pool(connect)
    report["load"] = measure(service, tokens, command, env)
    # The disposable in-memory variants need a matching in-memory authority.
    local = Rights(Store())
    local.change("U", both)
    local.change("V", ["Süd"])
    reader = local.issue("U")
    variants = Catalog(Store(), local, source, service.model, service.governor)
    variants.ingest("Nord", "nord.pdf")
    variants.ingest("Nord", "nord-title.pdf")
    require(variants.stats["ocr"] == 1 and variants.stats["passages"] == 4,
            "Reuse OCR but replace context-sensitive vectors")
    with rejected(PermissionError):
        variants.open(reader, anchor)
    variants.ingest("Nord", "nord-v2.pdf")
    require(variants.search(reader, "NORD-417", "exact")["hits"][0]["page"] == 3, "Shifted page")
    for pipeline, expected in (("v1", 3), ("v2", 5)):
        resumed = Catalog(Store(), local, source, service.model, service.governor)
        visits = []
        def stop(step):
            visits.append(step)
            if len(visits) == 2:
                raise InterruptedError()
        resumed.checkpoint = stop
        with rejected(InterruptedError):
            resumed.ingest("Nord", "nord-v2.pdf")
        require(not resumed.search(reader, "NORD-417", "exact")["hits"], "Unpublished")
        resumed.checkpoint = lambda _: None
        resumed.ingest("Nord", "nord-v2.pdf", pipeline=pipeline)
        require(resumed.stats["passages"] == expected, "Checkpoint compatibility")
        require(resumed.db.load()[1]["items"]["Nord"]["pages"][2]["text"] ==
                variants.db.load()[1]["items"]["Nord"]["pages"][2]["text"], "Restart")
    report["resume"] = "passed"
    def fail_rebuild(step):
        if step == "rebuild":
            raise InterruptedError()
    variants.checkpoint = fail_rebuild
    prior = variants.db.load()
    with rejected(InterruptedError):
        variants.rebuild("Nord", "B", guard=lambda: True)
    require(variants.db.load() == prior, "Partial rebuild visible")
    variants.checkpoint = lambda _: None
    variants.rebuild("Nord", "B", guard=lambda: True)
    require(variants.db.load()[1]["items"]["Nord"]["profile"] == "B", "Rebuild")
    # A second physical occurrence has its own independent permissions.
    shutil.copyfile(source / "nord.pdf", source / "copy.pdf")
    variants.ingest("Copy", "copy.pdf")
    require(len(variants.search(reader, "NORD-417", "exact")["hits"]) == 1, "Hidden copy")
    local.change("V", ["Copy", "Süd"])
    separate = local.issue("V")
    require([h["document"] for h in variants.search(separate, "NORD-417", "exact")["hits"]]
            == ["Copy"], "Wrong source")
    (source / "copy.pdf").unlink()
    variants.check_sources()
    require(not variants.search(separate, "NORD-417", "exact")["hits"], "Offline source")
    shutil.copyfile(source / "sued.pdf", source / "copy.pdf")
    variants.check_sources()
    require(not variants.search(separate, "NORD-417", "exact")["hits"], "Changed source")
    print("Restoring to a clean target", flush=True)
    target = work / "rebound"
    shutil.copytree(source, target)
    control = service.confirm(snapshot, key, work / "control", secrets.token_bytes(32))
    restored = Catalog(recovery, auth, target, service.model, service.governor)
    with rejected(PermissionError):
        restored.restore(snapshot, key, control=None)
    with rejected(ValueError):
        restored.restore(snapshot, secrets.token_bytes(32), control=control)
    wrong = Catalog(recovery, auth, work, service.model)
    with rejected(ValueError):
        wrong.restore(snapshot, key, control=control)
    part = next(snapshot.glob("part-*.bin"))
    content = part.read_bytes()
    part.unlink()
    with rejected(ValueError):
        restored.restore(snapshot, key, control=control)
    part.write_bytes(content[:-1] + bytes([content[-1] ^ 1]))
    with rejected(ValueError):
        restored.restore(snapshot, key, control=control)
    part.write_bytes(content)
    shutil.copyfile(source / "sued.pdf", target / "nord.pdf")
    with rejected(ValueError):
        restored.restore(snapshot, key, control=control)
    shutil.copyfile(source / "nord.pdf", target / "nord.pdf")
    require(recovery.load() == (0, {}), "Failed restore made visible")
    started = time.monotonic()
    restored.restore(snapshot, key, control=control)
    require(recovery.load()[1] == original, "Metadata mismatch")
    report["recovery_seconds"] = time.monotonic()-started
    with rejected(PermissionError):
        restored.open(v, anchor)
    env.update(CRAFT_DB=env["CRAFT_RECOVERY"], CRAFT_DB_ID=recovery._identity,
               CRAFT_SOURCE=str(target))
    report["replay"] = verify(restored, tokens, command, env)
    require(not restored.stats["ocr"] and not restored.stats["passages"], "Reindex")
    report["restore_counts"] = dict(restored.stats)
    restored.available.clear()
    require(restored.search(u, "NORD-417", "semantic") == {"hits": [], "partial": True},
            "Missing models")
    report["pool"] = service.governor.summary()
    return report


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--windows", action="store_true", help="Run the supplementary Edge checks")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="search-" + uuid.uuid4().hex + "-") as tmp:
        result = run(Path(tmp), args.windows)
    require(not Path(tmp).exists(), "Workspace cleanup")
    print(json.dumps(result, ensure_ascii=True))
