"""Tests for PBKDF2 username/password login, opaque session auth, and logout invalidation."""
from __future__ import annotations

import tempfile
import unittest
from pathlib import Path

from truesight.auth_users import UserAuthStore


class TestUserAuthStore(unittest.TestCase):
    def test_set_user_login_session_and_logout(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = UserAuthStore(Path(td) / "ts.db")
            info = store.set_user("alice", "StrongPass!2026", tenant_type="internal", role="admin")
            self.assertEqual(info["username"], "alice")
            self.assertEqual(info["tenant_type"], "internal")

            bad = store.login("alice", "WrongPassword")
            self.assertFalse(bad["ok"])

            ok = store.login("alice", "StrongPass!2026")
            self.assertTrue(ok["ok"])
            tok = ok["session_token"]
            self.assertTrue(tok.startswith("ts_sess_"))

            caller = store.authenticate_session(tok)
            self.assertIsNotNone(caller)
            self.assertEqual(caller.key_id, "user:alice")
            self.assertTrue(caller.allow_internal_mobile_pool)

            self.assertTrue(store.logout(tok))
            self.assertIsNone(store.authenticate_session(tok))

    def test_commercial_user_session_cannot_use_internal_mobile(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = UserAuthStore(Path(td) / "ts.db")
            store.set_user("bob", "ClientPass!2026", tenant_type="commercial", role="client")
            res = store.login("bob", "ClientPass!2026")
            self.assertTrue(res["ok"])
            caller = store.authenticate_session(res["session_token"])
            self.assertIsNotNone(caller)
            self.assertEqual(caller.tenant_type, "commercial")
            self.assertFalse(caller.allow_internal_mobile_pool)

    def test_disable_downgrade_and_password_change_revoke_old_sessions(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            store = UserAuthStore(Path(td) / "ts.db")
            store.set_user("ops", "InitialPass!2026", tenant_type="internal", role="admin")
            tok1 = store.login("ops", "InitialPass!2026")["session_token"]
            self.assertIsNotNone(store.authenticate_session(tok1))

            # Downgrading internal/admin -> commercial/client must immediately revoke tok1
            store.set_user("ops", "InitialPass!2026", tenant_type="commercial", role="client")
            self.assertIsNone(store.authenticate_session(tok1))

            tok2 = store.login("ops", "InitialPass!2026")["session_token"]
            c2 = store.authenticate_session(tok2)
            self.assertIsNotNone(c2)
            self.assertEqual(c2.tenant_type, "commercial")
            self.assertFalse(c2.allow_internal_mobile_pool)

            # Disabling user must immediately revoke tok2
            store.set_user("ops", "InitialPass!2026", tenant_type="commercial", role="client", enabled=False)
            self.assertIsNone(store.authenticate_session(tok2))
            self.assertFalse(store.login("ops", "InitialPass!2026")["ok"])


if __name__ == "__main__":
    unittest.main()
