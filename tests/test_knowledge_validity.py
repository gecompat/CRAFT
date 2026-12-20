"""Exercise the installed knowledge module through both real local transports."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing, contextmanager
from http.client import HTTPConnection
from importlib.util import find_spec
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier
import unittest
from unittest.mock import patch
from uuid import uuid4

from craft_app import mcp, portal
from craft_app.clients_check import _portal
from craft_app.knowledge import KnowledgeService, bind_authority
from craft_app.service import Catalog, Rights, digest
from craft_app.store import Store

HAS_KNOWLEDGE = find_spec("craft_knowledge") is not None
if HAS_KNOWLEDGE:
    # Broken installations must surface as failures, not missing optional features.
    from craft_knowledge.core import Knowledge
    from craft_knowledge.store import Store as KnowledgeStore


_TARGET = ("maintenance", "south")
_METHODS = ("knowledge_search", "knowledge_open", "knowledge_skills",
            "knowledge_skill", "knowledge_run")
_CHANNELS = ("http", "mcp")
_DEADLINE = 100
_TEXT = "Check the valve model"
_SKILL = "Valve precautions"


class Clock:
    def __init__(self):
        self.now = _DEADLINE - 2

    def __call__(self):
        return self.now

    def expire(self):
        self.now = _DEADLINE


class LocalClients:
    """Keep the original response envelope, including error bodies."""

    def __init__(self, service, token, port):
        self.token = token
        self.port = port
        self.session = mcp._Session(service, token)
        self.rpc("initialize", protocolVersion=mcp.PROTOCOL)
        self.session.respond(b'{"jsonrpc":"2.0","method":"notifications/initialized"}')

    def rpc(self, method, **params):
        request = dict(jsonrpc="2.0", id=1, method=method, params=params)
        raw = json.dumps(request).encode()
        return json.loads(self.session.respond(raw, encode=True))

    def call(self, channel, method, args):
        if channel == "mcp":
            return self.rpc("tools/call", name=method, arguments=args)
        with closing(HTTPConnection("127.0.0.1", self.port, timeout=10)) as client:
            client.request("POST", "/" + method, json.dumps(args).encode(), {
                "Origin": f"http://127.0.0.1:{self.port}",
                "Content-Type": "application/json",
                "Authorization": "Bearer " + self.token,
            })
            with client.getresponse() as response:
                return response.status, json.load(response)


@unittest.skipUnless(HAS_KNOWLEDGE, "Optional craft_knowledge module not installed")
class KnowledgeValidityTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory(prefix=f"knowledge-validity-{uuid4().hex}-")
        self.addCleanup(tmp.cleanup)
        data = b"Synthetic private workshop note"
        note = Path(tmp.name) / "note.txt"
        note.write_bytes(data)
        self.revision = digest(data)
        rights = Rights(Store())
        rights.change("reader", [])
        self.catalog = Catalog(Store(), rights, tmp.name)
        item = dict(file=note.name, revision=self.revision, online=True)
        self.catalog.db.commit(0, {"items": {"private-case": item}})

    def publish(self, text, source_expiry=None, release_expiry=None):
        source = self.kb.add("author", "maintenance", "north", "Private origin",
                             source="private-case", revision=self.revision,
                             expires=source_expiry)
        release = self.kb.propose("author", source, *_TARGET, text)
        self.kb.approve("author", release, reviewed=True, expires=release_expiry)
        return release

    @contextmanager
    def clients(self, deadline=None):
        self.clock = Clock()
        with patch.object(self.catalog.rights.store, "now", side_effect=self.clock):
            self.token = self.catalog.rights.issue("reader")
        db = KnowledgeStore()
        bind_authority(db, self.catalog.rights.store.load()[1]["issuer"])
        self.kb = Knowledge(db, clock=self.clock)
        self.kb.grant("author", "maintenance", "north", "read", "write", "derive", "share")
        self.kb.grant("author", *_TARGET, "approve", "read", "write")
        self.kb.grant("reader", *_TARGET, "read", "list", "inspect", "run")
        self.release = self.publish(_TEXT, _DEADLINE if deadline == "source" else None,
                                    _DEADLINE if deadline == "release" else None)
        self.skill = self.kb.add_skill("author", self.release, _SKILL)
        service = KnowledgeService(self.catalog, db, *_TARGET, clock=self.clock)
        self.catalog.checkpoint = lambda step: None
        with _portal(service, self.token) as port:
            yield LocalClients(service, self.token, port)

    def case(self, method):
        hit = dict(key=self.release, text=_TEXT)
        skill = dict(key=self.skill, name=_SKILL)
        return {
            "knowledge_search": ({"query": "valve"}, {"hits": [hit]}),
            "knowledge_open": ({"key": self.release}, hit),
            "knowledge_skills": ({}, {"skills": [skill]}),
            "knowledge_skill": ({"key": self.skill}, dict(skill, claim=self.release)),
            "knowledge_run": ({"key": self.skill}, dict(key=self.skill, text=_TEXT)),
        }[method]

    def assert_response(self, channel, response, expected=None):
        # Exact response shapes exclude leaked IDs, descriptions and partial results
        # in both the structured and plain-text representations.
        if channel == "http":
            if expected is None:
                self.assertEqual(response, (403, {"error": "Request unavailable."}))
            else:
                self.assertEqual(response, (200, expected))
        else:
            if expected is None:
                result = {"isError": True, "content": [{"type": "text", "text": "Unavailable."}]}
            else:
                result = {"structuredContent": expected,
                          "content": [{"type": "text", "text": json.dumps(expected)}]}
            self.assertEqual(response, {"jsonrpc": "2.0", "id": 1, "result": result})

    def check_all(self, clients, visible):
        empty = {"knowledge_search": {"hits": []}, "knowledge_skills": {"skills": []}}
        for channel in _CHANNELS:
            for method in _METHODS:
                with self.subTest(channel=channel, method=method, visible=visible):
                    args, expected = self.case(method)
                    response = clients.call(channel, method, args)
                    self.assert_response(channel, response, expected if visible else empty.get(method))

    def test_expiry_or_withdrawal_before_selection(self):
        for deadline in ("source", "release"):
            with self.subTest(deadline=deadline), self.clients(deadline) as clients:
                self.check_all(clients, True)
                self.clock.expire()
                self.check_all(clients, False)

        # The unbounded control remains visible at the finite cases' cutoff.
        with self.clients() as clients:
            self.clock.expire()
            self.check_all(clients, True)
            self.kb.withdraw("author", self.release)
            self.check_all(clients, False)

    def test_simultaneous_withdrawal_in_existing_sessions(self):
        for method in _METHODS:
            with self.subTest(method=method), self.clients() as clients:
                args, expected = self.case(method)
                revoked = []

                def withdraw():
                    self.kb.withdraw("author", self.release)
                    revoked.append(True)

                # The last participant withdraws once both requests are at output.
                boundary = Barrier(2, action=withdraw, timeout=5)

                def checkpoint(step):
                    if step == "before_output":
                        boundary.wait()

                self.catalog.checkpoint = checkpoint
                with ThreadPoolExecutor(max_workers=2) as pool:
                    calls = {name: pool.submit(clients.call, name, method, args)
                             for name in _CHANNELS}
                    for name, result in calls.items():
                        self.assert_response(name, result.result(), expected)
                self.assertEqual(revoked, [True])
                self.catalog.checkpoint = lambda step: None
                self.check_all(clients, False)

    def change_access(self, reason):
        if reason == "withdraw":
            self.kb.withdraw("author", self.release)
        else:
            self.clock.expire()

    def test_expiry_or_withdrawal_before_output(self):
        for reason in ("source", "release", "withdraw"):
            for channel in _CHANNELS:
                for method in _METHODS:
                    with self.subTest(reason=reason, channel=channel, method=method):
                        with self.clients(reason) as clients:
                            args, expected = self.case(method)
                            if reason != "withdraw":
                                # Time advances at the same boundary, still within the grant.
                                self.check_at_output(clients, channel, method, args, "valid", expected)
                            self.check_at_output(clients, channel, method, args, reason, expected)
                            self.check_all(clients, False)

                for method, field in (("knowledge_search", "hits"), ("knowledge_skills", "skills")):
                    with self.subTest(mixed=method, channel=channel, reason=reason):
                        with self.clients(reason) as clients:
                            self.check_mixed_list(clients, channel, method, field, reason)

    def check_at_output(self, clients, channel, method, args, reason, expected):
        changes = []

        def checkpoint(step):
            if step == "before_output" and not changes:
                if reason == "valid":
                    self.clock.now = _DEADLINE - 1
                else:
                    self.change_access(reason)
                changes.append(step)

        with patch.object(self.catalog, "checkpoint", checkpoint):
            response = clients.call(channel, method, args)
        self.assertEqual(changes, ["before_output"])
        self.assert_response(channel, response, expected)

    def check_mixed_list(self, clients, channel, method, field, reason):
        text = "Examine the valve seal"
        other = self.publish(text, _DEADLINE + 5, _DEADLINE + 10)
        skill = self.kb.add_skill("author", other, "Seal test")
        args, original = self.case(method)
        initial = clients.call(channel, method, args)
        body = initial[1] if channel == "http" else initial["result"]["structuredContent"]
        surviving = ({"key": other, "text": text} if field == "hits"
                     else {"key": skill, "name": "Seal test"})
        self.assertCountEqual(body[field], original[field] + [surviving])
        # A running request keeps the whole response. A fresh request sees the survivor.
        self.check_at_output(clients, channel, method, args, reason, body)
        self.assert_response(channel, clients.call(channel, method, args), {field: [surviving]})

    def test_expiry_or_withdrawal_after_response_encoding(self):
        for reason in ("source", "release", "withdraw"):
            for channel in _CHANNELS:
                for method in _METHODS:
                    with self.subTest(reason=reason, channel=channel, method=method):
                        with self.clients(reason) as clients:
                            args, expected = self.case(method)
                            module = mcp if channel == "mcp" else portal
                            encoded = []

                            def encode(value, *a, **kw):
                                text = json.dumps(value, *a, **kw)
                                if channel == "http" or "result" in value:
                                    if self.release in text or self.skill in text:
                                        self.change_access(reason)
                                        encoded.append(True)
                                return text

                            with patch.object(module, "json", wraps=json) as codec:
                                codec.dumps.side_effect = encode
                                response = clients.call(channel, method, args)
                            self.assertEqual(encoded, [True])
                            self.assert_response(channel, response, expected)
                            self.check_all(clients, False)

    def test_concurrent_requests_have_independent_deadlines(self):
        for deadline in ("source", "release"):
            for expiring, valid in (("http", "mcp"), ("mcp", "http")):
                with self.subTest(deadline=deadline, expiring=expiring):
                    with self.clients(deadline) as clients:
                        other = self.publish("Inspect the regulator")
                        # Both requests have selected a record when time advances.
                        boundary = Barrier(2, action=self.clock.expire, timeout=5)

                        def checkpoint(step):
                            if step == "before_output":
                                boundary.wait()

                        self.catalog.checkpoint = checkpoint
                        with ThreadPoolExecutor(max_workers=2) as pool:
                            expired = pool.submit(clients.call, expiring, "knowledge_open",
                                                  {"key": self.release})
                            live = pool.submit(clients.call, valid, "knowledge_open", {"key": other})
                            self.assert_response(expiring, expired.result(),
                                                 {"key": self.release, "text": _TEXT})
                            self.assert_response(valid, live.result(),
                                                 {"key": other, "text": "Inspect the regulator"})
                        self.assertEqual(self.clock.now, _DEADLINE)
                        self.catalog.checkpoint = lambda step: None
                        self.assert_response(expiring, clients.call(
                            expiring, "knowledge_open", {"key": self.release}))
