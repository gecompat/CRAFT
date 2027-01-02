"""Synthetic read contracts. The optional SQL check needs two empty disposable databases."""

from contextlib import closing
from hashlib import sha256
import json
from tempfile import TemporaryDirectory
from unittest import TestCase
from unittest.mock import Mock, patch

from craft_app.mcp import InvalidArguments, invoke
from craft_app.search import SearchSource, definition_topic
from craft_app.service import Catalog, PROFILES, Rights
from craft_app.sql_search import PROJECT, needle, phrase, project
from craft_app.store import Store
from craft_shared.documents import contains_phrase


_CONTROL_BLOCKS = ("first\x00second\x01third\x02fourth\x03fifth", "sixth")
_CONTROL_MATCHES = (("first", True), ("second", True), ("third", True), ("fourth", True),
                    ("fifth sixth", True), ("first second", False), ("second third", False),
                    ("third fourth", False), ("fourth fifth", False))


def _embedding(perfect=True, profile="A"):
    vector = [1., 0.] * 192 if perfect else [0., 1.] * 192
    return {"profile": PROFILES[profile], "vector": vector if profile == "A" else vector[::-1]}


def _document(prefix, count, perfect, *, extra_blocks=()):
    pages = []
    for number in range(1, count + 1):
        blocks = ["Straße alpha", "beta", "", "gamma unit-17", *extra_blocks]
        evidence = "\n".join(blocks)
        pages.append(dict(page=number, anchor=f"{prefix}-{number:03}", evidence=evidence,
                          text=evidence, blocks=blocks, embedding=_embedding(perfect)))
    return dict(online=True, revision="v1", file="sample.pdf", profile="A", pages=pages)


def _contract(case, catalog, authority, *, sql):
    reader = Rights(authority)
    reader.change("reader", [])
    token = reader.issue("reader")
    reader.change("reader", ["Visible"])
    reader.group("one", ["Visible", "visible"])
    reader.group("two", ["Visible"])
    reader.policy("reader", groups=["one", "two"], denied=["visible"])
    items = {"Visible": _document("z", 1, False, extra_blocks=("", *_CONTROL_BLOCKS)),
             "visible": _document("a", 105, True)}
    items["visible"]["file"] = "other.pdf"
    case.assertEqual(catalog.candidate("Visible"), (0, None))
    generation = catalog.commit(0, {"items": items})
    with patch.object(catalog, "load", side_effect=AssertionError("Catalog transfer")):
        case.assertEqual(catalog.candidate("Visible"), (generation, "sample.pdf"))
        case.assertEqual(catalog.candidate("visible"), (generation, "other.pdf"))
        case.assertEqual(catalog.candidate("Visible "), (generation, None))
        case.assertEqual(catalog.candidate("missing"), (generation, None))
    query = dict(action="search", query="alpha", fulltext=True)
    with catalog.request(authority, token, action="knowledge") as knowledge:
        case.assertEqual(knowledge.actor, "reader")
        case.assertTrue(knowledge.issuer)
        case.assertGreater(knowledge.revision, 0)
        case.assertGreater(knowledge.cutoff, 0)
        case.assertEqual(knowledge.source("Visible", "v1"), "sample.pdf")
        case.assertIsNone(knowledge.source("visible", "v1"))
        case.assertEqual(knowledge.source("visible", "v1", independent=True), "other.pdf")
        case.assertIsNone(knowledge.source("visible", "stale", independent=True))
        case.assertIsNone(knowledge.source("visible ", "v1", independent=True))
        with case.assertRaises(PermissionError):
            knowledge.open("a-001")
    with case.assertRaises(PermissionError):
        knowledge.source("Visible", "v1")
    with patch.object(catalog, "load", side_effect=AssertionError("Catalog transfer")), \
            patch.object(authority, "load", side_effect=AssertionError("Repeated authorization")):
        with catalog.request(authority, token, **query) as read:
            if sql:
                case.assertEqual(read.transaction_count(), 0)
            case.assertEqual(read.exact(), ["z-001"])
            case.assertEqual(read.fulltext(), ["z-001"])
            case.assertEqual(read.semantic("A", _embedding()), [])
            case.assertEqual(read.semantic("A", _embedding(False)), ["z-001"])
            with case.assertRaises(PermissionError):
                read.details(["a-001"])
            with case.assertRaises(PermissionError):
                read.open("z-001")
            with case.assertRaises(ValueError):
                read.semantic("A", dict(_embedding(), profile="other"))
    with case.assertRaises(PermissionError):
        read.exact()

    page = items["Visible"]["pages"][0]
    for term, hit in (("unit-17", True), ("Unit-1", False), ("STRASSE", True), ("alpha beta", True),
                      ("beta gamma", False), *_CONTROL_MATCHES):
        with catalog.request(authority, token, action="search", query=term) as read:
            case.assertEqual(read.exact(), ["z-001"] if hit else [], term)
            if hit:
                case.assertEqual(read.details(["z-001"])[0]["text"], page["evidence"])

    with catalog.request(authority, token, **query) as first:
        case.assertEqual(first.exact(), ["z-001"])
        reader.policy("reader", groups=["one"], denied=["Visible"])
        items["Visible"]["revision"] = "v2"
        catalog.commit(generation, {"items": items})
        case.assertEqual(first.fulltext(), ["z-001"])
        case.assertEqual(first.semantic("A", _embedding(False)), ["z-001"])
        case.assertEqual(first.details(["z-001"])[0]["revision"], "v1")
    with catalog.request(authority, token, **query) as second:
        case.assertNotEqual(first.request_id, second.request_id)
        for hits in (second.exact(), second.fulltext(), second.semantic("A", _embedding())):
            case.assertEqual(len(hits), 100)
            case.assertTrue(all(anchor.startswith("a-") for anchor in hits))
    with catalog.request(authority, token, action="open") as read:
        with case.assertRaises(PermissionError):
            read.open("z-001")
        case.assertEqual(read.open("a-001")["document"], "visible")
    reader.policy("reader")
    with catalog.request(authority, token, action="open") as read:
        case.assertEqual(read.open("z-001")["revision"], "v2")

    token = reader.issue("reader")
    issued = authority.load()[1]["sessions"][sha256(token.encode()).hexdigest()]["start"]
    reader.policy("reader", valid_from=issued + 10, valid_until=issued + 11)
    for offset, permitted in ((9, False), (10, True), (11, False)):
        with catalog.request(authority, token, action="search", query="alpha",
                             clock=lambda: issued + offset) as read:
            case.assertEqual(bool(read.exact()), permitted)
    last = authority.load()[1]["sessions"][sha256(token.encode()).hexdigest()]["last"]
    case.assertEqual(last, issued + 11)
    with case.assertRaises(PermissionError), catalog.request(
            authority, token, **query, clock=lambda: last + 900):
        case.fail("Expired session accepted")


def _activity_contract(case, catalog, authority):
    rights = Rights(authority)
    rights.change("activity-reader", ["Activity"])
    token = rights.issue("activity-reader")
    ticket = sha256(token.encode()).hexdigest()
    prior = authority.load()
    issued = prior[1]["sessions"][ticket]["start"]
    generation, snapshot = catalog.load()
    catalog.commit(generation, {"items": {**snapshot.get("items", {}),
                                        "Activity": _document("activity", 1, False)}})
    search = {"action": "search", "query": "alpha"}
    anchor = "activity-001"

    with catalog.request(authority, token, **search, clock=lambda: issued + 10, touch_activity=False) as read:
        case.assertIn(anchor, read.exact())
    with catalog.request(authority, token, action="open", clock=lambda: issued + 11, touch_activity=False) as read:
        case.assertEqual(read.open(anchor)["revision"], "v1")
        with case.assertRaises(PermissionError):
            read.open("missing-anchor")
    with case.assertRaises(PermissionError), catalog.request(
            authority, token, **search, clock=lambda: issued + 900, touch_activity=False):
        case.fail("Read without activity accepted an idle session")
    case.assertEqual(authority.load(), prior)

    with catalog.request(authority, token, **search, clock=lambda: issued + 12) as read:
        case.assertIn(anchor, read.exact())
    with catalog.request(authority, token, action="open", clock=lambda: issued + 14) as read:
        case.assertEqual(read.open(anchor)["revision"], "v1")
    expected = dict(prior[1]["sessions"][ticket], last=issued + 14)
    case.assertEqual(authority.load()[1]["sessions"][ticket], expected)

    rights.change("activity-reader", [])
    revoked = authority.load()
    with catalog.request(authority, token, **search, clock=lambda: issued + 16, touch_activity=False) as read:
        case.assertNotIn(anchor, read.exact())
    with catalog.request(authority, token, action="open", clock=lambda: issued + 17, touch_activity=False) as read:
        with case.assertRaises(PermissionError):
            read.open(anchor)
    case.assertEqual(authority.load(), revoked)
    version, state = authority.load()
    state["sessions"][ticket]["last"] = issued + 28_790
    authority.commit(version, state)
    near_end = authority.load()
    with case.assertRaises(PermissionError), catalog.request(
            authority, token, **search, clock=lambda: issued + 28_800, touch_activity=False):
        case.fail("Read without activity accepted a session past its absolute limit")
    case.assertEqual(authority.load(), near_end)
    case.assertTrue(rights.sign_out(token))
    with case.assertRaises(PermissionError), catalog.request(authority, token, **search, touch_activity=False):
        case.fail("Read without activity accepted a signed-out session")
    current, _ = catalog.load()
    catalog.commit(current, snapshot)


def _search_relevance(case, catalog, authority):
    class Model:
        def encode(self, texts, profile, *, query=False):
            return [_embedding(text != "unrelated subject", profile)["vector"] for text in texts]

    def item(anchor, profile, score, text):
        doc = _document(anchor, 1, True)
        doc["profile"] = profile
        doc["file"] = anchor + ".pdf"
        vector = [score, (1 - score ** 2) ** 0.5] * 192
        doc["pages"][0].update(text=text, evidence=text, blocks=[text], embedding={
            "profile": PROFILES[profile], "vector": vector if profile == "A" else vector[::-1]})
        return doc

    rights = Rights(authority)
    rights.change("searcher", ["strong", "near", "far", "same-space"])
    token = rights.issue("searcher")
    generation, previous = catalog.load()
    items = {"strong": item("strong", "A", 0.95, "Traffic may pass over the viaduct."),
             "near": item("near", "A", 0.82, "A bridge permits vehicles to cross the river."),
             "far": item("far", "A", 0.80, "The road crossing is temporary."),
             "same-space": item("same-space", "B", 0.95, "An overpass connects both roads."),
             "private": item("private", "B", 1.0, "A private crossing."),
             "unknown": item("unknown", "B", 0.95, "A different embedding space.")}
    items["unknown"]["pages"][0]["embedding"]["profile"] = "uncalibrated"
    generation = catalog.commit(generation, {"items": {**previous.get("items", {}), **items}})
    with TemporaryDirectory(prefix="search-relevance-") as source:
        search = Catalog(catalog, rights, source, Model())

        def ids(text, mode):
            return [hit["document"] for hit in search.search(token, text, mode)["hits"]]

        case.assertEqual(ids("unrelated subject", "semantic"), [])
        case.assertEqual(ids("unrelated subject", "hybrid"), [])
        case.assertEqual(ids("road crossing", "exact"), ["far"])
        hits = ids("road crossing", "semantic")
        case.assertCountEqual(hits, ["strong", "near", "same-space"])
        case.assertLess(hits.index("strong"), hits.index("near"))
        case.assertCountEqual(ids("road crossing", "hybrid"), ["strong", "near", "far", "same-space"])
        rights.change("searcher", ["unknown"])
        case.assertEqual(ids("different embedding space", "exact"), ["unknown"])
        with case.assertRaisesRegex(ValueError, "Incompatible embeddings"):
            ids("road crossing", "semantic")
    catalog.commit(generation, previous)


def _definition_relevance(case, catalog, authority, *, term="rockfall", hybrid=False):
    class Model:
        def encode(self, texts, profile, *, query=False):
            return [_embedding(profile=profile)["vector"] for _ in texts]

    def item(name, profile, score, blocks, *, context=""):
        doc = _document(name, 1, True)
        doc["profile"] = profile
        vector = [score, (1 - score ** 2) ** 0.5] * 192
        evidence = "\n".join(blocks)
        doc["pages"][0].update(text=context + evidence, evidence=evidence, blocks=blocks, embedding={
            "profile": PROFILES[profile], "vector": vector if profile == "A" else vector[::-1]})
        return doc

    items = {
        "cliff": item("cliff", "A", 0.89, [term, "modelling estimates where fragments will land."]),
        "quarry": item("quarry", "B", 0.88, [f"{term} modeling guides placement of catch fences."]),
        "spaced": item("spaced", "B", 0.85, [
            f"{term} remains difficult to predict when rain changes the stability of steep ground and loose "
            "fragments strike the slopes below the old quarry. Numerical modelling estimates the runout."
        ]),
        "paraphrase": item("paraphrase", "B", 0.94, ["Simulate the paths of boulders that break from cliffs."]),
        "slope": item("slope", "A", 0.95, ["Assess drainage and groundwater in unstable slopes."]),
        "fence": item("fence", "B", 0.96, ["Inspect hardware on installed protective fences."]),
        "block": item("block", "A", 0.93, [term, "", "Modeling soil saturation"]),
        "word": item("word", "B", 0.91, [f"The {term} modeling_tool logs daily inspections."]),
        "prefixed": item("prefixed", "A", 0.96, [f"Bed{term} is a test label for modeling worker shifts."]),
        "homonym": item("homonym", "B", 0.97, ["Modeling worker shifts can improve warehouse staffing."]),
        "cross-page": item("cross-page", "A", 0.98, [f"Warning: {term} closes the road."]),
        "context": item("context", "A", 0.92, ["Quarry activity is restricted during nesting season."],
                        context=f"{term} modeling\n"),
        "private": item("private", "B", 0.99, [f"{term} modeling"]),
        "below": item("below", "A", 0.80, [f"{term} modelling"]),
    }
    [next_page] = item("cross-page-next", "A", 0.97, ["Modeling catch fence performance takes time."])["pages"]
    items["cross-page"]["pages"].append(dict(next_page, page=2))
    items["context"]["file"] = f"{term} modeling.pdf"
    labels = set(items) - {"private"}
    rights = Rights(authority)
    rights.change("definition-reader", sorted(labels))
    token = rights.issue("definition-reader")
    generation, previous = catalog.load()
    generation = catalog.commit(generation, {"items": {**previous.get("items", {}), **items}})
    with TemporaryDirectory(prefix="search-definition-") as source:
        search = Catalog(catalog, rights, source, Model())

        def hits(query, mode="semantic"):
            return search.search(token, query, mode)["hits"]

        literal = f"{term} modeling"
        definition = f"Was ist {term.title()} Modelling?"
        baseline = hits(literal)
        baseline_ids = [hit["document"] for hit in baseline]
        case.assertCountEqual(baseline_ids, [*(labels - {"below"}), "cross-page"])
        topic_ids = {"cliff", "quarry"}
        word_ids = {"spaced", "block"}
        expected = [hit for hit in baseline if hit["document"] in topic_ids]
        expected.extend(hit for hit in baseline if hit["document"] in word_ids)
        expected.extend(hit for hit in baseline if hit["document"] not in topic_ids | word_ids)
        case.assertNotEqual(baseline, expected)
        for query in (definition, f'What is "{literal}"?', f"What does {term} modelling mean?"):
            with case.subTest(query=query):
                # The same public fields, scores, and pages remain available.
                case.assertEqual(hits(query), expected)
        for query in (f"Where is {literal}?", f"What is {term}?", "What is a fence or a net?"):
            case.assertEqual(hits(query), baseline)
        case.assertEqual(hits(definition, "exact"), [])
        if hybrid:
            case.assertEqual(hits(definition, "hybrid"), baseline)
        rights.change("definition-reader", sorted(labels - {"quarry"}))
        case.assertEqual(hits(definition), hits(literal))
        case.assertIn("cliff", {hit["document"] for hit in hits(definition)})
    catalog.commit(generation, previous)


def _conditional_search(case, store, authority, *, catalog_store=None):
    reader = Rights(authority)
    labels = ["conditional-source", "conditional-other"]
    reader.change("conditional-reader", labels)
    token = reader.issue("conditional-reader")
    generation, snapshot = store.load()
    items = snapshot.get("items", {}) | {
        labels[0]: _document("conditional-source", 1, True),
        labels[1]: _document("conditional-other", 1, True),
    }
    generation = store.commit(generation, snapshot | {"items": items})
    with TemporaryDirectory() as directory:
        catalog = Catalog(catalog_store if catalog_store is not None else store, reader, directory)
        with catalog.db.request(authority, token, action="knowledge") as read:
            case.assertIsNotNone(read.source(labels[0], "v1"))
            binding = SearchSource(labels[0], "v1", read.issuer, read.revision)

        def exact(source=binding):
            return catalog.search(token, "alpha", "exact", touch_activity=False,
                                  required_source=source)["hits"]

        with case.assertRaisesRegex(ValueError, "Confirm activity separately"):
            catalog.search(token, "alpha", "exact", required_source=binding)
        case.assertEqual(exact(), exact(None))
        case.assertEqual({hit["document"] for hit in exact()}, set(labels))
        for invalid in (binding._replace(document="Conditional-source"),
                        binding._replace(document=labels[0] + " "),
                        binding._replace(revision="v1 "),
                        binding._replace(issuer="other"),
                        dict(binding._asdict())):
            with case.assertRaisesRegex(PermissionError, "^Request unavailable$"):
                exact(invalid)

        def withdraw(phase):
            if phase == "after_scope":
                reader.change("conditional-reader", [labels[1]])

        catalog.checkpoint = withdraw
        case.assertEqual({hit["document"] for hit in exact()}, set(labels))
        catalog.checkpoint = lambda _: None
        with case.assertRaisesRegex(PermissionError, "^Request unavailable$"):
            exact()
        case.assertEqual({hit["document"] for hit in exact(None)}, {labels[1]})
        with catalog.db.request(authority, token, action="knowledge") as read:
            unavailable = binding._replace(authority_revision=read.revision)
        for invalid in (unavailable, unavailable._replace(document="conditional-missing")):
            with case.assertRaisesRegex(PermissionError, "^Request unavailable$"):
                exact(invalid)

        reader.change("conditional-reader", labels)
        with catalog.db.request(authority, token, action="knowledge") as read:
            current = binding._replace(authority_revision=read.revision)
        case.assertEqual({hit["document"] for hit in exact(current)}, set(labels))
        items[labels[0]]["revision"] = "v2"
        generation = store.commit(generation, snapshot | {"items": items})
        with case.assertRaisesRegex(PermissionError, "^Request unavailable$"):
            exact(current)
        case.assertEqual({hit["document"] for hit in exact(current._replace(revision="v2"))}, set(labels))
    store.commit(generation, snapshot)


class RequestTests(TestCase):
    def test_conditional_search_checks_the_source_in_its_own_request(self):
        _conditional_search(self, Store(), Store())

    def test_memory_contract(self):
        _contract(self, Store(), Store(), sql=False)

    def test_reads_can_preserve_idle_activity_without_changing_protection(self):
        _activity_contract(self, Store(), Store())

    def test_activity_policy_is_not_an_evidence_argument(self):
        service = Mock()
        with self.assertRaises(InvalidArguments):
            invoke(service, "synthetic-ticket", "search", {"query": "alpha", "touch_activity": False})
        with self.assertRaises(InvalidArguments):
            invoke(service, "synthetic-ticket", "open", {"anchor": "activity-001", "touch_activity": False})
        self.assertEqual(service.mock_calls, [])

        invoke(service, "synthetic-ticket", "search", {"query": "alpha"})
        service.search.assert_called_once_with("synthetic-ticket", "alpha", "hybrid")
        service.reset_mock()
        invoke(service, "synthetic-ticket", "search", {"query": "alpha"}, touch_activity=False)
        service.search.assert_called_once_with("synthetic-ticket", "alpha", "hybrid", touch_activity=False)
        invoke(service, "synthetic-ticket", "open", {"anchor": "activity-001"}, touch_activity=False)
        service.open.assert_called_once_with("synthetic-ticket", "activity-001", touch_activity=False)

    def test_search_relevance(self):
        _search_relevance(self, Store(), Store())

    def test_definitions_prioritize_authorized_page_phrases_and_words(self):
        _definition_relevance(self, Store(), Store(), hybrid=True)
        _definition_relevance(self, Store(), Store(), term="rock-fall")

    def test_definition_word_groups_deduplicate_spelling_variants(self):
        self.assertEqual(definition_topic("What is modeling modelling?").word_groups, ())
        topic = definition_topic("What is rock-fall modelling modeling?")
        self.assertEqual(topic.word_groups, ((needle("rock-fall"),), (needle("modeling"), needle("modelling"))))

    def test_phrase_markers_match_the_shared_boundaries(self):
        blocks = ["unit-17 example", "alpha", "", "end"]
        encoded = phrase("unit-17 example alpha") + "\x03" + phrase("end")
        for term in ("unit", "-17", "17", "XAMPLE", "example alpha", "alpha end", "end"):
            self.assertEqual(needle(term) in encoded, contains_phrase(blocks, term))

    def test_projection_preserves_evidence_with_reserved_controls(self):
        item = _document("marker", 1, False, extra_blocks=("", *_CONTROL_BLOCKS))
        page = item["pages"][0]
        evidence = page["evidence"]
        cursor = Mock()
        project(cursor, 1, {"items": {"marker": item}})
        cursor.execute.assert_called_once()
        statement, (payload, generation) = cursor.execute.call_args.args
        self.assertEqual((statement, generation), (PROJECT, 1))
        [row] = json.loads(payload)
        self.assertEqual(row["evidence"], evidence)
        self.assertEqual(row["passage"], evidence)
        self.assertEqual(page["evidence"], evidence)
        self.assertEqual(page["blocks"][-2:], list(_CONTROL_BLOCKS))
        for term, hit in _CONTROL_MATCHES:
            with self.subTest(term=term):
                self.assertEqual(needle(term) in row["phrase"], hit)
                self.assertEqual(contains_phrase(page["blocks"], term), hit)
        for control in "\x00\x01\x02\x03":
            with self.assertRaises(ValueError):
                needle(f"first{control}second")

    def test_isolation_after_abort_and_nested_read(self):
        catalog, authority = Store(), Store()
        rights = Rights(authority)
        rights.change("one", ["first"])
        rights.change("two", [])
        catalog.commit(0, {"items": {"first": _document("z", 1, False)}})
        first, second = rights.issue("one"), rights.issue("two")
        with self.assertRaises(InterruptedError):
            with catalog.request(authority, first, action="search", query="alpha") as outer:
                with catalog.request(authority, second, action="search", query="alpha") as inner:
                    self.assertEqual(inner.exact(), [])
                    with self.assertRaises(PermissionError):
                        outer.exact()
                self.assertEqual(outer.exact(), ["z-001"])
                raise InterruptedError()
        with self.assertRaises(PermissionError):
            outer.exact()


def exercise_sql(connect_catalog, connect_authority):
    """Run only on fresh databases dedicated to this call. The caller owns teardown."""
    case = TestCase()
    for connect in (connect_catalog, connect_authority):
        with closing(connect()) as connection, connection.cursor() as cursor:
            cursor.execute("SELECT COUNT(*) FROM sys.tables WHERE is_ms_shipped=0")
            case.assertEqual(cursor.fetchone()[0], 0, "Expected empty databases")
    catalog, authority = Store(connect_catalog), Store(connect_authority)
    _contract(case, catalog, authority, sql=True)
    _activity_contract(case, catalog, authority)
    _search_relevance(case, catalog, authority)
    _conditional_search(case, catalog, authority)
    _definition_relevance(case, catalog, authority, hybrid=True)
    _definition_relevance(case, catalog, authority, term="rock-fall")
    rights = Rights(authority)
    rights.policy("reader")
    rights.change("second", [])
    first, second = rights.issue("reader"), rights.issue("second")
    args = dict(action="search", query="alpha")

    def reopen():
        return (Store.open(connect_catalog, database=catalog._database,
                           store_id=catalog._identity, role="catalog"),
                Store.open(connect_authority, database=authority._database,
                           store_id=authority._identity, role="authority"))

    catalog, authority = reopen()
    # A connection loan returns the very same SQL session to the next reader.
    with closing(connect_catalog()) as connection:
        class Loan:
            autocommit = connection.autocommit
            cursor = connection.cursor

            def close(self):
                with connection.cursor() as cursor:
                    cursor.execute("""SELECT @@TRANCOUNT, OBJECT_ID('tempdb..#Pages'),
                                      OBJECT_ID('tempdb..#Allowed'), OBJECT_ID('tempdb..#Binding'),
                                      OBJECT_ID('tempdb..#Origins')""")
                    case.assertEqual(tuple(cursor.fetchone()), (0, None, None, None, None))

        with patch.object(catalog, "_connect", Loan):
            with catalog.request(authority, second, action="knowledge") as read:
                case.assertIsNone(read.source("Visible", "v2"))
                case.assertEqual(read.transaction_count(), 0)
            with case.assertRaises(InterruptedError):
                with catalog.request(authority, first, **args) as read:
                    case.assertEqual(read.exact(), ["z-001"])
                    raise InterruptedError()
            with catalog.request(authority, second, **args) as read:
                case.assertEqual(read.exact(), [])
            with case.assertRaises(PermissionError), catalog.request(authority, "missing", **args):
                case.fail("Accepted an invalid session")
    with patch.object(authority, "_connect", connect_catalog), \
            case.assertRaises(PermissionError), catalog.request(authority, first, **args):
        case.fail("Accepted an unrelated authority connection")
    case.assertTrue(rights.sign_out(first))
    catalog, authority = reopen()
    with case.assertRaises(PermissionError), catalog.request(authority, first, **args):
        case.fail("Accepted a signed-out session after reopening")
    with catalog.request(authority, second, **args) as read:
        case.assertEqual(read.exact(), [])
    first = rights.issue("reader")
    version, state = authority.load()
    state["grants"]["reader "] = ["visible"]
    authority.commit(version, state)
    with case.assertRaises(PermissionError), catalog.request(authority, first, **args):
        case.fail("Accepted an ambiguous actor")
