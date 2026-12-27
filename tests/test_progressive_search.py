"""Use real catalog requests and Governor slots with synthetic local inputs."""

from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Event
from time import monotonic, sleep
import unittest
from unittest.mock import patch

from craft_app import progressive_search, service
from craft_app.progressive_search import ProgressiveSearch
from craft_app.store import Store


PHRASE = "spill valve"


class Model:
    def __init__(self):
        self.started = Event()
        self.resume = Event()
        self.resume.set()
        self.failure = None

    def encode(self, texts, profile, query=False):
        if query:
            self.started.set()
            if not self.resume.wait(8):
                raise RuntimeError("Test did not release its synthetic model")
            if self.failure:
                raise self.failure
        return [([0., 1.] if PHRASE in text and not query else [1., 0.]) + [0.] * 382
                for text in texts]


def extract_fixture(data, cache):
    text = data.decode("ascii")
    return [{"page": 1, "text": text, "blocks": [text], "method": "native",
             "digest": service.digest(data), "cache_hit": False}]


class ProgressiveSearchTests(unittest.TestCase):
    def setUp(self):
        area = TemporaryDirectory(prefix="progressive-")
        self.addCleanup(area.cleanup)
        self.root = Path(area.name)
        self.rights = service.Rights(Store())
        self.rights.change("reader", ["first", "extra", "another"])
        self.token = self.rights.issue("reader")
        self.model = Model()
        self.catalog = service.Catalog(Store(), self.rights, self.root, self.model)
        self.governor = self.catalog.governor
        self.publish("first", "The spill valve is in the first cabinet.")
        self.publish("extra", "Synthetic emergency shutoff procedure.")
        self.pilot = ProgressiveSearch(self.catalog)
        self.addCleanup(self.pilot.close)
        self.addCleanup(self.model.resume.set)

    def publish(self, document, text):
        filename = document + ".fixture"
        (self.root / filename).write_text(text, encoding="ascii")
        with patch.object(service, "extract_pdf", extract_fixture):
            self.catalog.ingest(document, filename)

    def start(self, **options):
        started = self.pilot.start(self.token, PHRASE, followup=True, **options)
        self.assertIsNotNone(started["job"])
        self.assertEqual(started["exact"]["hits"][0]["document"], "first")
        return started

    def wait_for(self, condition):
        deadline = monotonic() + 5
        while not condition():
            if monotonic() >= deadline:
                self.fail("The expected synthetic state was not reached")
            sleep(0.005)

    def finished(self, job):
        self.wait_for(lambda: self.pilot.status(self.token, job)["state"]
                      not in {"running", "budget_elapsed", "cancelling"})
        return self.pilot.result(self.token, job)

    def test_exact_is_available_while_followup_waits_and_duplicate_does_not_run(self):
        self.model.resume.clear()
        try:
            started = self.start()
            self.assertTrue(self.model.started.wait(5))
            job = started["job"]
            self.assertEqual(self.pilot.status(self.token, job)["state"], "running")
            self.assertIsNone(self.pilot.result(self.token, job)["evidence"])
            self.assertEqual(self.pilot.start(self.token, PHRASE, followup=True)["followup"]["state"],
                             "busy")
            other = self.pilot.start(self.token, "first cabinet", followup=True)
            self.assertEqual(other["exact"]["hits"][0]["document"], "first")
            self.assertEqual(other["followup"]["state"], "skipped")
            started["exact"]["hits"][0]["anchor"] = "local edit"
        finally:
            self.model.resume.set()
        result = self.finished(job)
        self.assertEqual(result["evidence"]["supplement"]["document"], "extra")
        self.assertNotEqual(result["evidence"]["first"]["anchor"], "local edit")
        self.assertEqual([item["operation"] for item in self.catalog.usage].count("search_followup"), 1)
        self.assertEqual([item.kind for item in self.governor.history].count("background"), 3)

    def test_one_fresh_delivery_rejects_changed_first_or_supplement(self):
        for document, contents in (("first", "Revised spill valve instructions."),
                                   ("extra", "A different emergency shutoff procedure.")):
            with self.subTest(document=document):
                job = self.start()["job"]
                self.assertEqual(self.finished(job)["followup"]["state"], "available")
                (self.root / (document + ".fixture")).write_text(contents, encoding="ascii")
                unavailable = self.pilot.result(self.token, "missing")
                self.assertEqual(self.pilot.result(self.token, job), unavailable)
                self.publish(document, contents)
                self.assertEqual(self.pilot.result(self.token, job), unavailable)
                self.pilot.forget(self.token, job)

    def test_withdrawal_during_worker_and_other_sessions_are_neutral(self):
        self.model.resume.clear()
        try:
            job = self.start()["job"]
            self.assertTrue(self.model.started.wait(5))
            peer = self.rights.issue("reader")
            self.assertEqual(self.pilot.status(peer, job), self.pilot.status(peer, "missing"))
            self.assertEqual(self.pilot.cancel(peer, job), self.pilot.cancel(peer, "missing"))
            self.assertEqual(self.pilot.forget(peer, job), self.pilot.forget(peer, "missing"))
            self.rights.change("reader", ["first"])
        finally:
            self.model.resume.set()
        self.assertEqual(self.finished(job), self.pilot.result(self.token, "missing"))
        self.rights.change("reader", ["first", "extra"])
        self.assertEqual(self.pilot.result(self.token, job)["followup"]["state"], "available")
        self.rights.change("reader", ["extra"])
        self.assertEqual(self.pilot.result(self.token, job), self.pilot.result(self.token, "missing"))
        self.rights.sign_out(self.token)
        self.assertEqual(self.pilot.result(self.token, job), self.pilot.result(self.token, "missing"))

    def test_interactive_search_overtakes_queued_followup(self):
        with ThreadPoolExecutor(max_workers=1) as callers:
            with self.governor.slot("test-owner", kind="interactive", allowed=lambda: True):
                job = self.start()["job"]
                self.wait_for(lambda: len(self.governor.pending) == 1)
                ordinary = callers.submit(self.catalog.search, self.token, PHRASE, "hybrid")
                self.wait_for(lambda: len(self.governor.pending) == 2)
            self.assertTrue(ordinary.result(5)["hits"])
            self.assertEqual(self.finished(job)["followup"]["state"], "available")
        self.assertEqual([attempt.kind for attempt in self.governor.history[-2:]],
                         ["interactive", "background"])

    def test_rerank_also_uses_background_without_a_nested_slot(self):
        self.catalog.switch("B")
        self.publish("another", "Synthetic supplementary shutoff note.")
        # A and B each rank one non-exact hit first and force the tie-break.
        with patch.object(service, "similarity", return_value=1.0) as compare:
            job = self.start()["job"]
            self.assertEqual(self.finished(job)["followup"]["state"], "available")
        self.assertEqual(compare.call_count, 2)
        followup = next(item for item in self.catalog.usage if item["operation"] == "search_followup")
        self.assertEqual([item["kind"] for item in followup["calls"]], ["background"] * 3)

    def test_cancel_wakes_queued_work_without_admitting_a_model(self):
        with self.governor.slot("test-owner", kind="interactive", allowed=lambda: True):
            job = self.start()["job"]
            self.wait_for(lambda: len(self.governor.pending) == 1)
            self.assertEqual(self.pilot.cancel(self.token, job)["state"], "cancelling")
            self.assertEqual(self.finished(job)["followup"]["state"], "cancelled")
            self.assertEqual(self.governor.pending, ())
        self.assertFalse(self.model.started.is_set())
        self.assertEqual(self.governor.active, 0)

    def test_running_model_releases_its_own_slot_after_cancel(self):
        self.model.resume.clear()
        try:
            job = self.start()["job"]
            self.assertTrue(self.model.started.wait(5))
            self.pilot.cancel(self.token, job)
            self.assertEqual(self.pilot.status(self.token, job)["state"], "cancelling")
            self.assertEqual(self.governor.active, 1)
        finally:
            self.model.resume.set()
        self.assertEqual(self.finished(job)["followup"]["state"], "cancelled")
        self.assertEqual(self.governor.active, 0)
        self.pilot.close()
        self.assertEqual(self.pilot.diagnostics(), ())
        self.assertEqual(self.pilot.status(self.token, job)["state"], "unavailable")

    def test_close_cancels_and_joins_queued_work_without_releasing_another_slot(self):
        with self.governor.slot("test-owner", kind="interactive", allowed=lambda: True):
            job = self.start()["job"]
            self.wait_for(lambda: len(self.governor.pending) == 1)
            self.pilot.close()
            self.assertEqual(self.governor.pending, ())
            self.assertEqual(self.governor.active, 1)
            self.assertEqual(self.pilot.status(self.token, job)["state"], "unavailable")
        self.assertFalse(self.model.started.is_set())

    def test_budget_and_partial_followup_keep_the_exact_result(self):
        with self.governor.slot("test-owner", kind="interactive", allowed=lambda: True):
            job = self.start(budget_seconds=0.1)["job"]
            self.assertEqual(self.finished(job)["followup"]["state"], "timed_out")
            self.assertFalse(self.model.started.is_set())
        self.pilot.forget(self.token, job)
        self.catalog.available.clear()
        initial = self.start()
        job = initial["job"]
        self.assertEqual(self.finished(job), self.pilot.result(self.token, "missing"))
        self.assertEqual(self.pilot.diagnostics()[-1]["category"], "partial")
        self.assertFalse(initial["exact"]["partial"])

    def test_expired_budget_does_not_claim_to_stop_an_active_call(self):
        self.model.resume.clear()
        try:
            job = self.start()["job"]
            self.assertTrue(self.model.started.wait(5))
            with patch.object(progressive_search, "monotonic", return_value=monotonic() + 6):
                self.assertEqual(self.pilot.status(self.token, job)["state"], "budget_elapsed")
                self.assertEqual(self.governor.active, 1)
                self.model.resume.set()
                self.assertEqual(self.finished(job)["followup"]["state"], "timed_out")
        finally:
            self.model.resume.set()
        self.assertEqual(self.governor.active, 0)

    def test_failure_is_safe_even_when_diagnostics_fail(self):
        self.model.failure = RuntimeError("synthetic private detail")
        job = self.start()["job"]
        failure = self.finished(job)
        diagnostic = self.pilot.diagnostics()[-1]
        self.assertEqual((diagnostic["operation"], diagnostic["cause"]), ("followup", "Cause undetermined."))
        for field in ("reference", "message"):
            self.assertEqual(failure["followup"][field], diagnostic[field])
        self.assertNotIn("private detail", repr(failure) + repr(diagnostic))
        self.pilot.forget(self.token, job)
        with patch.object(self.pilot, "_record", side_effect=RuntimeError("test")):
            next_job = self.start()["job"]
            self.assertEqual(self.finished(next_job)["followup"]["state"], "failed")

    def test_unresolved_delivery_failure_has_the_same_neutral_reply(self):
        job = self.start()["job"]
        self.assertEqual(self.finished(job)["followup"]["state"], "available")
        with patch.object(self.catalog.db, "request", side_effect=RuntimeError("private detail")):
            missing = self.pilot.result(self.token, "missing")
            self.assertEqual(self.pilot.result(self.token, job), missing)
        event = self.pilot.diagnostics()[-1]
        self.assertEqual(event["operation"], "result")
        self.assertEqual(event["message"], missing["followup"]["message"])
        self.assertEqual(event["cause"], "Cause undetermined.")

    def test_completed_jobs_expire_and_evict_abandoned_sessions(self):
        for _ in range(8):
            abandoned = self.rights.issue("reader")
            self.assertIsNotNone(self.pilot.start(abandoned, PHRASE)["job"])
            self.rights.sign_out(abandoned)
        self.assertEqual(len(self.pilot._jobs), 8)
        self.assertTrue(all(PHRASE not in repr(job) for job in self.pilot._jobs.values()))
        oldest = next(iter(self.pilot._jobs))
        current = self.pilot.start(self.token, PHRASE)["job"]
        self.assertIsNotNone(current)
        self.assertNotIn(oldest, self.pilot._jobs)
        self.assertEqual(len(self.pilot._jobs), 8)
        with patch.object(progressive_search, "monotonic", return_value=monotonic() + 301):
            self.assertEqual(self.pilot.status(self.token, current)["state"], "unavailable")
            self.assertEqual(len(self.pilot._jobs), 0)
