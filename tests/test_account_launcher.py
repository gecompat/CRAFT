"""Verify the trusted local launcher and recovery without real account changes."""

from contextlib import redirect_stdout
from io import StringIO
import os
import subprocess
import sys
import unittest
from unittest.mock import patch

from craft_app import account_launcher
from craft_app.accounts import LocalAccounts
from craft_app.os_identity import native_os_identity, native_recovery_host
from craft_app.service import Rights
from craft_app.store import Store


_PASSWORD = "Synthetic account passphrase"
_NEW_PASSWORD = "Synthetic replacement passphrase"
_HOST = "synthetic-authority-host"


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.store = Store()
        self.rights = Rights(self.store)
        self.accounts = LocalAccounts(self.rights, verified_os_identity=lambda: ("test", "subject"))

    def provision_admin(self, *, separate=False):
        with patch("craft_app.accounts.native_recovery_host", return_value=_HOST):
            return self.accounts.provision("example-admin", "Example Admin", _PASSWORD, first=True,
                                           separate_admin=separate, enable_recovery=True)

    def recover(self):
        with patch("craft_app.accounts.native_recovery_host", return_value=_HOST):
            return self.accounts.recover_admin("example-admin", _NEW_PASSWORD)

    def test_personal_recovery_revokes_existing_sessions_and_has_no_content_sign_in(self):
        admin = self.provision_admin()
        reader = self.accounts.provision("example-reader", "Example Reader", _PASSWORD)
        self.rights.change(admin, ["sample preview"])
        self.rights.change(reader, ["other preview"])
        self.accounts.link_os("example-admin", _PASSWORD)
        password_ticket = self.accounts.sign_in("example-admin", _PASSWORD)
        os_ticket = self.accounts.sign_in_from_os()
        unaffected = self.accounts.sign_in("example-reader", _PASSWORD)
        original_policy = self.store.load()[1]["grants"]
        self.assertEqual(self.rights.check(os_ticket), {"sample preview"})
        self.assertEqual(self.recover(), admin)
        for ticket in (password_ticket, os_ticket):
            with self.assertRaises(PermissionError):
                self.rights.check(ticket)
        for password in (_PASSWORD, _NEW_PASSWORD):
            with self.assertRaises(PermissionError):
                self.accounts.sign_in("example-admin", password)
            with self.assertRaises(PermissionError):
                self.accounts.link_os("example-admin", password)
        with self.assertRaises(PermissionError):
            self.accounts.sign_in_from_os()
        self.assertEqual(self.rights.check(unaffected), {"other preview"})
        state = self.store.load()[1]
        self.assertEqual(state["grants"], original_policy)
        self.assertEqual([(event["actor"], event["action"])
                          for event in state["local_recovery_events"]],
                         [(admin, "enable"), (admin, "recover")])
        self.assertNotIn(_HOST, str(state))
        account = self.accounts.provision("new-reader", "New Reader", _PASSWORD,
                                          admin=("example-admin", _NEW_PASSWORD))
        self.assertEqual(self.store.load()[1]["grants"][account], [])

    def test_separate_admin_stays_administrative_and_recovery_denies_bad_authority(self):
        admin = self.provision_admin(separate=True)
        ordinary = self.accounts.provision("example-reader", "Example Reader", _PASSWORD)
        before = self.store.load()
        with self.assertRaises(PermissionError):
            self.accounts.sign_in("example-admin", _PASSWORD)
        with self.assertRaises(PermissionError):
            self.accounts.provision("next", "Next", _PASSWORD, admin=("example-reader", _PASSWORD))
        for result in (PermissionError("Ordinary process"), "another host"):
            proof = {"side_effect": result} if isinstance(result, Exception) else {"return_value": result}
            with patch("craft_app.accounts.native_recovery_host", **proof):
                with self.assertRaises(PermissionError):
                    self.accounts.recover_admin("example-admin", _NEW_PASSWORD)
        with patch("craft_app.accounts.native_recovery_host", return_value=_HOST):
            with self.assertRaises(PermissionError):
                self.accounts.recover_admin("example-reader", _NEW_PASSWORD)
            with self.assertRaises(RuntimeError), patch.object(
                    self.store, "commit", side_effect=RuntimeError("Conflicting write")):
                self.accounts.recover_admin("example-admin", _NEW_PASSWORD)
        self.assertEqual(self.store.load(), before)
        self.assertEqual(self.recover(), admin)
        access = self.accounts.sign_in("example-reader", _PASSWORD)
        self.assertEqual(self.rights.session(access)[0], ordinary)
        with self.assertRaises(PermissionError):
            self.accounts.sign_in("example-admin", _NEW_PASSWORD)
        self.accounts.provision("next", "Next", _PASSWORD, admin=("example-admin", _NEW_PASSWORD))

    def test_legacy_recovery_requires_explicit_elevated_enrollment_and_current_password(self):
        admin = self.accounts.provision("example-admin", "Example Admin", _PASSWORD)
        with patch("craft_app.accounts.native_recovery_host", return_value=_HOST):
            with self.assertRaises(PermissionError):
                self.accounts.recover_admin("example-admin", _NEW_PASSWORD)
            with self.assertRaises(PermissionError):
                self.accounts.enable_admin_recovery("example-admin", _PASSWORD)
            with self.assertRaises(PermissionError):
                self.accounts.enable_admin_recovery("example-admin", _NEW_PASSWORD,
                                                    adopt_legacy_admin=True)
            self.accounts.enable_admin_recovery("example-admin", _PASSWORD,
                                                adopt_legacy_admin=True)
        self.assertEqual(self.recover(), admin)

    def test_replacing_native_link_requires_password_and_revokes_prior_sessions(self):
        actor = self.accounts.provision("example-reader", "Example Reader", _PASSWORD)
        self.accounts.link_os("example-reader", _PASSWORD)
        token = self.accounts.sign_in_from_os()
        next_session = LocalAccounts(self.rights, verified_os_identity=lambda: ("test", "next"))
        with self.assertRaises(PermissionError):
            next_session.link_os("example-reader", _NEW_PASSWORD, replace_link=True)
        self.assertEqual(self.rights.session(token)[0], actor)
        next_session.link_os("example-reader", _PASSWORD, replace_link=True)
        with self.assertRaises(PermissionError):
            self.accounts.sign_in_from_os()
        with self.assertRaises(PermissionError):
            self.rights.check(token)
        self.assertEqual(self.rights.session(next_session.sign_in_from_os())[0], actor)

    def test_launcher_setup_enrolls_and_recovers_without_publishing_a_secret(self):
        console = StringIO()
        with patch("craft_app.accounts.native_recovery_host", return_value=_HOST), patch.object(
                account_launcher, "_open_authority", return_value=(self.rights, None)), patch.object(
                account_launcher, "_private_password",
                side_effect=(_PASSWORD, _PASSWORD, _NEW_PASSWORD, _NEW_PASSWORD)), redirect_stdout(console):
            account_launcher.main(["setup", "example-admin", "Example Admin", "--separate-admin"])
            account_launcher.main(["recover-admin", "example-admin"])
        self.assertEqual(console.getvalue().splitlines(), ["Local account operation completed."] * 2)


@unittest.skipUnless(sys.platform == "win32" or sys.platform.startswith("linux"), "native platforms")
class NativeProofTests(unittest.TestCase):
    def test_current_process_proof_never_publishes_or_persists_identity(self):
        current = native_os_identity()
        self.assertTrue(bool(current[0] and current[1]))
        self.assertTrue(native_os_identity() == current)

    @unittest.skipUnless(sys.platform.startswith("linux"), "Linux session semantics")
    def test_new_kernel_session_requires_new_link(self):
        request = (
            "from craft_app.os_identity import native_os_identity; import os; "
            "first = native_os_identity(); os.setsid(); "
            "raise SystemExit(0 if first != native_os_identity() else 1)"
        )
        child = subprocess.run([sys.executable, "-B", "-c", request], capture_output=True, timeout=10)
        self.assertTrue(child.returncode == 0 and not child.stdout and not child.stderr)

    def test_normal_process_cannot_recover(self):
        if sys.platform == "win32":
            import ctypes
            elevated = bool(ctypes.windll.shell32.IsUserAnAdmin())
        else:
            elevated = os.geteuid() == 0
        if elevated:
            self.skipTest("Test process already has administrator privileges")
        with self.assertRaises(PermissionError):
            native_recovery_host()
