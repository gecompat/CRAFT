"""Synthetic local administration and registered-module departure reports."""

import json
from unittest import TestCase
from unittest.mock import patch

from craft_app.account_launcher import main
from craft_app.accounts import LocalAccounts, _credential, _password
from craft_app.departure import ModuleImpact
from craft_app.service import Rights
from craft_app.store import Store


class DepartureTests(TestCase):
    def setUp(self):
        self.rights = Rights(Store())
        self.accounts = LocalAccounts(self.rights)
        self.password = "Synthetic departure passphrase"
        self.admin = ("sample-admin", self.password)
        self.accounts.provision(self.admin[0], "Admin", self.password, first=True)
        self.actor = self.accounts.provision("sample-reader", "Reader", self.password)
        self.rights.change(self.actor, ["direct", "denied"])
        self.rights.group("departing", ["exclusive", "shared", "retired"])
        self.rights.group("remaining", ["shared"])
        self.rights.policy(self.actor, groups=["departing", "remaining"], denied=["denied"])
        self.rights.retire("retired")

    def analyze(self, mode, **kwargs):
        return self.accounts.analyze_departure("sample-reader", mode=mode, admin=self.admin, **kwargs)

    def test_partial_and_full_reports_are_read_only(self):
        seen = []

        def work(scope):
            seen.append(scope)
            return ModuleImpact(("work-exit",), ("work-stay",) if scope.membership else (),
                                ("task-1",), ("document-1",))

        def archive(scope):
            return ModuleImpact(responsibilities=("review-1",))

        adapters = {"work": work, "archive": archive}
        before = self.rights.store.load()
        partial = self.analyze("partial", membership="departing", adapters=adapters)
        self.assertEqual(partial.scope.actor, self.actor)
        self.assertEqual(partial.scope, seen[0])
        self.assertEqual(partial.scope.revision, before[1]["revision"])
        self.assertEqual([report.module for report in partial.modules], ["base", "archive", "work"])
        base, archive_report, work_report = (report.impact for report in partial.modules)
        self.assertEqual(base.ending_rights, ("exclusive",))
        self.assertEqual(base.retained_rights, ("direct", "shared"))
        self.assertEqual(archive_report.responsibilities, ("review-1",))
        self.assertEqual(work_report.ending_rights, ("work-exit",))
        self.assertEqual(work_report.retained_rights, ("work-stay",))
        self.assertEqual(work_report.responsibilities, ("task-1",))
        self.assertEqual(work_report.transferable_business_objects, ("document-1",))
        for mode in ("regular", "immediate"):
            with self.subTest(mode=mode):
                report = self.analyze(mode, adapters=adapters)
                self.assertTrue(report.complete)
                self.assertEqual(report.modules[0].impact.ending_rights,
                                 ("direct", "exclusive", "shared"))
                self.assertEqual(report.modules[0].impact.retained_rights, ())
                self.assertEqual(report.modules[0].block_status, "not_applicable")
        self.assertEqual(self.rights.store.load(), before)

    def test_missing_and_empty_responses_and_independent_block(self):
        token = self.rights.issue(self.actor)

        def unavailable(_):
            raise OSError("private module error")

        adapters = {"empty": lambda _: ModuleImpact(), "missing": unavailable}
        preview = self.analyze("immediate", adapters=adapters)
        self.assertFalse(preview.complete)
        self.assertEqual(self.rights.check(token), {"direct", "exclusive", "shared"})
        with patch.object(self.accounts, "analyze_departure", side_effect=AssertionError):
            self.assertTrue(self.accounts.block("sample-reader", admin=self.admin))
        with self.assertRaises(PermissionError):
            self.rights.check(token)
        before = self.rights.store.load()
        report = self.analyze("immediate", adapters=adapters)
        base, empty, missing = report.modules
        self.assertFalse(report.complete)
        self.assertEqual(base.block_status, "confirmed")
        self.assertEqual(empty.impact, ModuleImpact())
        self.assertEqual(empty.block_status, "unconfirmed")
        self.assertIsNone(missing.impact)
        self.assertEqual(missing.block_status, "unconfirmed")
        self.assertNotIn("private module error", repr(report))
        report = self.analyze("immediate", adapters={
            "empty": lambda _: ModuleImpact(block_confirmed=True),
            "missing": lambda _: ModuleImpact(),
        })
        self.assertTrue(report.complete)
        self.assertEqual(report.modules[1].block_status, "confirmed")
        self.assertEqual(report.modules[2].block_status, "unconfirmed")
        self.assertEqual(self.rights.store.load(), before)

    def test_refuses_unauthorized_invalid_and_stale_previews(self):
        invoked = []

        def report(scope):
            invoked.append(scope)
            return ModuleImpact()

        with self.assertRaises(PermissionError):
            self.accounts.analyze_departure(
                "sample-reader", mode="regular", admin=("sample-reader", self.password),
                adapters={"work": report})
        for mode, membership in (("partial", None), ("partial", "unknown"),
                                 ("regular", "departing"), ("other", None)):
            with self.subTest(mode=mode, membership=membership), self.assertRaises(ValueError):
                self.analyze(mode, membership=membership, adapters={"work": report})
        self.assertFalse(invoked)

        def change_during_report(scope):
            self.rights.change(scope.actor, ["new"])
            return ModuleImpact()

        with self.assertRaisesRegex(RuntimeError, "Authority changed"):
            self.analyze("regular", adapters={"work": change_during_report})

    def test_expected_modules_survive_adapter_loss_and_are_read_again(self):
        expected = ("archive", "work")
        tasks = ["task-1"]
        session = self.rights.issue(self.actor)
        before = self.rights.store.load()

        def read_work(scope):
            self.assertEqual(scope.actor, self.actor)
            self.assertEqual(scope.membership, "departing")
            return ModuleImpact(responsibilities=tuple(tasks), transferable_business_objects=("document-1",))

        available = {"archive": lambda _: ModuleImpact()}
        for registrations in (available, available | {"work": None}):
            missing = self.analyze("partial", membership="departing",
                                   adapters=registrations, expected_modules=expected)
            self.assertEqual([report.module for report in missing.modules], ["base", "archive", "work"])
            self.assertFalse(missing.complete)
            self.assertEqual(missing.modules[1].impact, ModuleImpact())
            self.assertIsNone(missing.modules[2].impact)

        base_only = self.analyze("partial", membership="departing")
        self.assertTrue(base_only.complete)
        self.assertEqual([report.module for report in base_only.modules], ["base"])

        available["work"] = read_work
        first = self.analyze("partial", membership="departing", adapters=available, expected_modules=expected)
        self.assertTrue(first.complete)
        tasks.append("task-2")
        second = self.analyze("partial", membership="departing", adapters=available, expected_modules=expected)
        self.assertTrue(second.complete)
        self.assertEqual(first.modules[2].impact.responsibilities, ("task-1",))
        self.assertEqual(second.modules[2].impact.responsibilities, ("task-1", "task-2"))
        self.assertEqual(second.modules[2].impact.transferable_business_objects, ("document-1",))
        self.assertEqual(self.rights.check(session), {"direct", "exclusive", "shared"})
        self.assertEqual(self.rights.store.load(), before)

    def test_expected_modules_reject_unbound_adapters_before_reading_any_module(self):
        invoked = []

        def response(scope):
            invoked.append(scope)
            return ModuleImpact()

        adapters = {"archive": response, "unbound": response}
        with self.assertRaisesRegex(ValueError, "Unexpected departure module registration"):
            self.analyze("regular", adapters=adapters, expected_modules=("work", "archive"))
        with self.assertRaisesRegex(ValueError, "Invalid departure module name"):
            self.analyze("regular", expected_modules=("base",))
        self.assertFalse(invoked)

    def test_does_not_return_a_preview_after_admin_password_rotation(self):
        def rotate_password(_):
            version, state = self.rights.store.load()
            for account in state["local_accounts"].values():
                if account["login"] == self.admin[0]:
                    account["password"] = _credential(_password("Different synthetic password"))
            self.rights.store.commit(version, state)
            return ModuleImpact()

        with self.assertRaises(PermissionError):
            self.analyze("regular", adapters={"work": rotate_password})

    def test_trusted_cli_outputs_only_the_base_report(self):
        with patch("craft_app.account_launcher._open_authority", return_value=(self.rights, None)), \
                patch("craft_app.account_launcher._private_password", return_value=self.password), \
                patch("builtins.print") as output:
            main(["analyze-departure", "sample-reader", "partial", "--membership", "departing",
                  "--administrator", "sample-admin"])
        output.assert_called_once()
        data = json.loads(output.call_args.args[0])
        self.assertTrue(data["complete"])
        self.assertEqual(data["coverage"], "base_only")
        self.assertEqual([item["module"] for item in data["modules"]], ["base"])
        self.assertEqual(data["modules"][0]["impact"]["ending_rights"], ["exclusive"])
        self.assertNotIn(self.password, output.call_args.args[0])
