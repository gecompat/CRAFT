"""Exercise the local account and session contract with synthetic identities."""

from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from http.client import HTTPConnection
import json
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Barrier, Thread
import unittest
from unittest.mock import patch

from reportlab.pdfgen.canvas import Canvas

from craft_app import mcp, portal
from craft_app.accounts import LocalAccounts
from craft_app.service import Catalog, Rights, _authority
from craft_app.store import Store


_EXAMPLE_PASSWORD = "Sample-only passphrase"


class SyntheticModel:
    def encode(self, texts, profile, query=False):
        return [[1.0] + [0.0] * 383 for _ in texts]


class LocalAccountTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights)

    def provision(self, login="sample-reader"):
        return self.accounts.provision(login, "Sample Display", _EXAMPLE_PASSWORD)

    def test_block_revokes_all_sessions_and_survives_reopen(self):
        admin = ("sample-admin", _EXAMPLE_PASSWORD)
        self.accounts.provision(admin[0], "Admin", admin[1], first=True)
        actor = self.provision()
        native = LocalAccounts(self.rights, verified_os_identity=lambda: ("test", "reader"))
        native.link_os("sample-reader", _EXAMPLE_PASSWORD)
        sessions = [native.sign_in_from_os(),
                    self.accounts.sign_in("sample-reader", _EXAMPLE_PASSWORD)]
        with self.assertRaises(PermissionError):
            self.accounts.block(admin[0], admin=admin)
        self.assertTrue(self.accounts.block("sample-reader", admin=admin))
        version, state = self.store.load()
        self.assertFalse(self.accounts.block("sample-reader", admin=admin))
        self.assertEqual(self.store.load()[0], version)
        self.assertFalse(state["sessions"])

        reopened = Store()
        reopened.commit(0, state)
        reopened_rights = Rights(reopened)
        reopened_accounts = LocalAccounts(
            reopened_rights, verified_os_identity=lambda: ("test", "reader"))
        for token in sessions:
            with self.assertRaises(PermissionError):
                reopened_rights.session(token)
        with self.assertRaises(PermissionError):
            reopened_rights.issue(actor)
        with self.assertRaises(PermissionError):
            reopened_accounts.sign_in("sample-reader", _EXAMPLE_PASSWORD)
        with self.assertRaises(PermissionError):
            reopened_accounts.sign_in_from_os()
        recovered = Store()
        recovered.commit(0, _authority(state))
        with self.assertRaises(PermissionError):
            Rights(recovered).issue(actor)

    def test_remove_membership_retries_without_losing_independent_grants(self):
        admin = ("sample-admin", _EXAMPLE_PASSWORD)
        self.accounts.provision(admin[0], "Admin", admin[1], first=True)
        actor = self.provision()
        self.rights.change(actor, ["direct"])
        self.rights.group("departing", ["exclusive", "shared"])
        self.rights.group("remaining", ["shared"])
        self.rights.group("concurrent", ["new"])
        self.rights.policy(actor, groups=["departing", "remaining"])
        token = self.rights.issue(actor)
        self.assertEqual(self.rights.check(token), {"direct", "exclusive", "shared"})
        commit = self.store.commit

        def concurrent_update(version, state):
            current_version, current = self.store.load()
            current["memberships"][actor].append("concurrent")
            current["revision"] += 1
            commit(current_version, current)
            self.store.commit.side_effect = commit
            return commit(version, state)

        with patch.object(self.store, "commit", side_effect=concurrent_update):
            self.assertTrue(self.accounts.remove_membership("sample-reader", "departing", admin=admin))
        self.assertEqual(self.rights.check(token), {"direct", "shared", "new"})
        version, state = self.store.load()
        self.assertFalse(self.accounts.remove_membership("sample-reader", "departing", admin=admin))
        self.assertEqual(self.store.load()[0], version)
        reopened = Store()
        reopened.commit(0, state)
        self.assertEqual(Rights(reopened).check(token), {"direct", "shared", "new"})

    def test_password_authentication_and_privileged_grants_are_separate(self):
        self.rights.change("sample-reader", ["other actor's source"])
        actor = self.provision()
        other = self.provision("second-reader")
        _, state = self.store.load()
        first = state["local_accounts"][actor]["password"]
        second = state["local_accounts"][other]["password"]
        self.assertNotEqual(first["salt"], second["salt"])
        self.assertNotEqual(first["tag"], second["tag"])
        self.assertNotIn(_EXAMPLE_PASSWORD, json.dumps(state))
        self.assertNotIn("local_accounts", _authority(state))
        for login, password in (("sample-reader", "different sample password"),
                                ("absent-reader", _EXAMPLE_PASSWORD),
                                ("sample-reader", None), ("sample-reader", "\ud800" * 15)):
            with self.assertRaisesRegex(PermissionError, "Local sign-in denied"):
                self.accounts.sign_in(login, password)
        self.assertEqual(self.store.load()[1], state)

        reopened = Store()
        reopened.commit(0, json.loads(json.dumps(state)))
        rights = Rights(reopened)
        token = LocalAccounts(rights).sign_in("SAMPLE-READER", _EXAMPLE_PASSWORD)
        self.assertEqual(rights.session(token)[:2], (actor, set()))
        self.assertNotIn(token, json.dumps(reopened.load()[1]))
        self.assertEqual(rights.session(rights.issue("sample-reader"))[:2],
                         ("sample-reader", {"other actor's source"}))

        restored = Store()
        restored.commit(0, _authority(state))
        restored_accounts = LocalAccounts(Rights(restored))
        with self.assertRaises(PermissionError):
            restored_accounts.sign_in("sample-reader", _EXAMPLE_PASSWORD)
        self.assertNotEqual(restored_accounts.provision("sample-reader", "Sample Display",
                                                        _EXAMPLE_PASSWORD), actor)

    def test_profile_validation_and_duplicate_name_leave_the_store_unchanged(self):
        for login, display, password in (("", "Sample Display", _EXAMPLE_PASSWORD),
                                          ("sample-reader", "", _EXAMPLE_PASSWORD),
                                          ("sample-reader", "Sample Display", "short")):
            with self.assertRaises(ValueError):
                self.accounts.provision(login, display, password)
        self.assertEqual(self.store.load(), (0, {}))
        self.provision()
        before = self.store.load()
        with self.assertRaises(ValueError):
            self.provision("SAMPLE-READER")
        self.assertEqual(self.store.load(), before)

    def test_first_provision_has_one_winner_under_contention(self):
        meet = Barrier(2, timeout=5)
        commit = self.store.commit

        def wait_before_commit(version, state):
            if version == 0:
                meet.wait()
            return commit(version, state)

        def enroll(name):
            try:
                return self.accounts.provision(name, "Sample Display", _EXAMPLE_PASSWORD, first=True)
            except ValueError:
                return None

        with patch.object(self.store, "commit", side_effect=wait_before_commit):
            with ThreadPoolExecutor(max_workers=2) as pool:
                results = list(pool.map(enroll, ("first-reader", "second-reader")))
        winner, = [result for result in results if result is not None]
        self.assertEqual(self.store.load()[1]["grants"], {winner: []})

    def test_switch_revokes_the_previous_session_only_after_commit(self):
        first = self.provision()
        second = self.provision("second-reader")
        active = self.accounts.sign_in("sample-reader", _EXAMPLE_PASSWORD)
        peer = self.accounts.sign_in("sample-reader", _EXAMPLE_PASSWORD)
        with self.assertRaises(PermissionError):
            self.accounts.sign_in("second-reader", "wrong example password", replace=active)
        with patch.object(self.store, "commit", side_effect=RuntimeError("Stale generation")):
            with self.assertRaises(RuntimeError):
                self.accounts.sign_in("second-reader", _EXAMPLE_PASSWORD, replace=active)
        self.assertEqual(self.rights.session(active)[0], first)
        new = self.accounts.sign_in("second-reader", _EXAMPLE_PASSWORD, replace=active)
        self.assertEqual(self.rights.session(new)[0], second)
        self.assertEqual(self.rights.session(peer)[0], first)
        with self.assertRaises(PermissionError):
            self.rights.check(active)

    def test_os_proof_binding_conflict_sign_out_and_explicit_resume(self):
        actor = self.provision()
        self.provision("second-reader")
        with self.assertRaises(PermissionError):
            self.accounts.sign_in_from_os()
        proof = ("test-installation", "stable-subject")
        accounts = LocalAccounts(self.rights, verified_os_identity=lambda: proof)
        with self.assertRaises(PermissionError):
            accounts.sign_in_from_os()
        with self.assertRaises(PermissionError):
            accounts.link_os("sample-reader", "wrong example password")
        accounts.link_os("sample-reader", _EXAMPLE_PASSWORD)
        with self.assertRaises(PermissionError):
            accounts.link_os("second-reader", _EXAMPLE_PASSWORD)
        token = accounts.sign_in_from_os()
        self.assertEqual(self.rights.session(token)[0], actor)
        for proof in (("test-installation", "newly-assigned-subject"),
                      ("other-installation", "stable-subject"), "sample-reader", None):
            with self.assertRaises(PermissionError):
                accounts.sign_in_from_os()
        proof = ("test-installation", "stable-subject")
        self.assertTrue(self.rights.sign_out(token))
        with self.assertRaises(PermissionError):
            self.rights.check(token)
        password_token = accounts.sign_in("sample-reader", _EXAMPLE_PASSWORD)
        self.assertEqual(self.rights.session(password_token)[0], actor)
        restarted_launcher = LocalAccounts(Rights(self.store), verified_os_identity=lambda: proof)
        with self.assertRaises(PermissionError):
            restarted_launcher.sign_in_from_os()
        restarted_launcher.link_os("sample-reader", _EXAMPLE_PASSWORD)
        self.assertEqual(self.rights.session(restarted_launcher.sign_in_from_os())[0], actor)

    def test_os_login_racing_sign_out_cannot_reenter_after_the_commit(self):
        self.provision()
        accounts = LocalAccounts(self.rights, verified_os_identity=lambda: ("local-test", "subject"))
        accounts.link_os("sample-reader", _EXAMPLE_PASSWORD)
        first = accounts.sign_in_from_os()
        commit = self.store.commit
        with patch.object(self.store, "commit") as update:
            def sign_out_first(version, state):
                update.side_effect = commit
                self.assertTrue(self.rights.sign_out(first))
                return commit(version, state)

            update.side_effect = sign_out_first
            with self.assertRaises(PermissionError):
                accounts.sign_in_from_os()
        self.assertEqual(self.store.load()[1]["sessions"], {})

    def test_rights_withdrawal_and_closed_portal_sign_out(self):
        actor = self.provision()
        self.rights.change(actor, ["sample"])
        self.accounts = LocalAccounts(self.rights, verified_os_identity=lambda: ("test", "subject"))
        self.accounts.link_os("sample-reader", _EXAMPLE_PASSWORD)
        token = self.accounts.sign_in_from_os()
        peer = self.accounts.sign_in("sample-reader", _EXAMPLE_PASSWORD)
        with TemporaryDirectory() as area:
            root = Path(area)
            pdf = Canvas(str(root / "example.pdf"), invariant=1)
            pdf.drawString(40, 720, "Sample protected preview")
            pdf.save()
            catalog = Catalog(Store(), self.rights, root, SyntheticModel())
            catalog.ingest("sample", "example.pdf")
            with portal.serve(catalog, token, local_sign_out=True) as server:
                worker = Thread(target=server.serve_forever, args=(0.02,))
                worker.start()
                try:
                    with closing(HTTPConnection(*server.server_address, timeout=5)) as client:
                        origin = "http://" + server.gateway.local
                        client.request("GET", "/")
                        with client.getresponse() as response:
                            self.assertEqual(response.status, 200)
                            html = response.read().decode("utf-8")
                            self.assertIn('data-sign-out="true">Sign out', html)
                            self.assertNotIn(token, html)

                        def post(path, body, *, bearer=token, origin=origin):
                            client.request("POST", path, json.dumps(body), {
                                "Authorization": "Bearer " + bearer, "Origin": origin,
                                "Content-Type": "application/json",
                            })
                            with client.getresponse() as response:
                                return response.status, json.load(response)

                        query = {"query": "preview", "mode": "exact"}
                        client.request("POST", "/recover-admin", "{}", {
                            "Authorization": "Bearer " + token, "Origin": origin,
                            "Content-Type": "application/json",
                            "X-OS-User": "synthetic", "X-OS-Process": "1234",
                        })
                        with client.getresponse() as response:
                            self.assertEqual(response.status, 404)
                            response.read()
                        status, result = post("/search", query)
                        self.assertEqual(status, 200)
                        target = {"anchor": result["hits"][0]["anchor"]}
                        self.assertIn("protected preview", post("/open", target)[1]["text"])
                        self.rights.change(actor, [])
                        self.assertEqual(post("/search", query)[1]["hits"], [])
                        self.assertEqual(post("/open", target)[0], 403)
                        with self.assertRaises(PermissionError):
                            mcp.invoke(catalog, token, "open", target)
                        self.assertEqual(post("/sign_out", {}, bearer=peer)[0], 401)
                        self.assertEqual(post("/sign_out", {}, origin="http://outside.test")[0], 403)
                        self.assertEqual(post("/sign_out", {"actor": actor})[0], 400)
                        with patch.object(self.store, "commit", side_effect=RuntimeError("Write failed")):
                            self.assertEqual(post("/sign_out", {})[0], 500)
                        self.assertEqual(self.rights.session(token)[0], actor)
                        self.assertEqual(post("/sign_out", {}), (200, {"signed_out": True}))
                        self.assertEqual(post("/sign_out", {}), (200, {"signed_out": True}))
                        self.assertEqual(post("/search", query)[0], 403)
                        self.assertEqual(self.rights.session(peer)[0], actor)
                        with self.assertRaises(PermissionError):
                            self.accounts.sign_in_from_os()
                finally:
                    server.shutdown()
                    worker.join()

    def test_recovery_revokes_new_previews_at_the_request_boundary(self):
        host = "synthetic-installation"
        with patch("craft_app.accounts.native_recovery_host", return_value=host):
            actor = self.accounts.provision("reader-admin", "Reader Admin", _EXAMPLE_PASSWORD,
                                            first=True, enable_recovery=True)
        self.rights.change(actor, ["sample"])
        token = self.accounts.sign_in("reader-admin", _EXAMPLE_PASSWORD)
        with TemporaryDirectory() as area:
            root = Path(area)
            pdf = Canvas(str(root / "example.pdf"), invariant=1)
            pdf.drawString(40, 720, "Sample protected preview")
            pdf.save()
            catalog = Catalog(Store(), self.rights, root, SyntheticModel())
            catalog.ingest("sample", "example.pdf")
            result = catalog.search(token, "preview", mode="exact")
            anchor = result["hits"][0]["anchor"]

            def recover_after_admission(stage):
                if stage == "after_scope":
                    with patch("craft_app.accounts.native_recovery_host", return_value=host):
                        self.accounts.recover_admin("reader-admin", "Replacement admin passphrase")

            catalog.checkpoint = recover_after_admission
            self.assertIn("protected preview", catalog.open(token, anchor)["text"])
            with self.assertRaises(PermissionError):
                mcp.invoke(catalog, token, "open", {"anchor": anchor})
