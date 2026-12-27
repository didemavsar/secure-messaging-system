import json
from pathlib import Path
import tempfile
import time
import unittest
from tests.auth_helpers import setup_tls
from client.signing import client_key
from crypto.signatures import public_hex
from server import tls

from client.signup import SignUpError, sign_up_user
from server.config import ServerConfig
from server.protocol import KeyExchangeAlgorithm
from server.relay_server import RelayServer
from server.users import UserRegistrationError, UserRegistry


def _connected_after_close(server: RelayServer) -> list[str]:
    # Kayıt bağlantısı kapandıktan sonra sunucunun oturumu silmesi birkaç ms sürebilir.
    deadline = time.monotonic() + 3
    while server.connected_client_ids() and time.monotonic() < deadline:
        time.sleep(0.01)
    return server.connected_client_ids()


class UserRegistryUnitTests(unittest.TestCase):
    def test_legacy_record_preserved_but_rejected(self):
        """Eski biçimdeki sabit örnek kayıt yeni kullanıcı eklendiğinde de korunur."""
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "users.json"
            old = dict(username="elif", iterations=200000, peppered=False, salt="00"*16,
                       hash_algorithm="PBKDF2-HMAC-SHA256+AES-128-CBC",
                       iv="AAAAAAAAAAAAAAAAAAAAAA==",
                       sealed_hash="75HjjcwNAjlKcCdG/udJ5AnsPzoMCbMalPdJkkeB/48RPt3LIL7lGJYBjL8LVmEv")
            path.write_text(json.dumps({"elif": old}))
            registry = UserRegistry(path)
            self.assertIsNone(registry.authenticate("elif", "gizli123"))
            registry.register_user("ayse", "gizli123")
            self.assertEqual(json.loads(path.read_text())["elif"], old)

    def test_register_user_persists_hashed_password_and_reloads(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            users_path = Path(tmp) / "users.json"
            registry = UserRegistry(users_path)

            res = registry.register_user("elif", "gizli123")
            self.assertEqual(res["username"], "elif")
            self.assertTrue(registry.is_registered("elif"))
            self.assertEqual(registry.list_usernames(), ["elif"])

            raw_text = users_path.read_text(encoding="utf-8")
            self.assertNotIn("gizli123", raw_text)
            self.assertNotIn("password\"", raw_text)
            saved = json.loads(raw_text)["elif"]
            self.assertEqual(len(saved["salt"]), 32)
            self.assertEqual(saved["iterations"], 200_000)
            self.assertEqual(saved["hash_algorithm"], "PBKDF2-HMAC-SHA256")
            self.assertEqual(len(bytes.fromhex(saved["password_hash"])), 32)
            self.assertTrue({"nonce", "tag", "sealed_hash"}.isdisjoint(saved))
            self.assertFalse((Path(tmp) / ".users.key").exists())

            registry.register_user("ayse", "gizli123")
            saved_ayse = json.loads(users_path.read_text(encoding="utf-8"))["ayse"]
            self.assertNotEqual(saved["salt"], saved_ayse["salt"])
            self.assertNotEqual(saved["password_hash"], saved_ayse["password_hash"])

            reloaded = UserRegistry(users_path)
            self.assertTrue(reloaded.is_registered("ELIF"))
            self.assertEqual(reloaded.authenticate("ELIF", "gizli123"), "elif")
            self.assertIsNone(reloaded.authenticate("elif", "wrong"))

    def test_validations_and_duplicate_rejections(self) -> None:
        registry = UserRegistry()
        registry.register_user("Elif", "sifre1")

        for bad_user in ("", "ab", "a b", "auto", "other", "OTHER"):
            with self.assertRaises(UserRegistrationError):
                registry.register_user(bad_user, "sifre1")

        for bad_pass in ("", "123", "    "):
            with self.assertRaises(UserRegistrationError):
                registry.register_user("ayse", bad_pass)

        with self.assertRaises(UserRegistrationError) as ctx:
            registry.register_user("elif", "baska_sifre")
        self.assertEqual(ctx.exception.code, "USERNAME_TAKEN")


class SignUpIntegrationTests(unittest.TestCase):
    def setUp(self):
        setup_tls(self)

    def test_signup_insecure_and_does_not_open_chat_session(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server = RelayServer(
                ServerConfig(
                    host="127.0.0.1",
                    port=0,
                    mode="insecure",
                    received_dir=root / "received",
                    users_file=root / "users.json",
                )
            )
            server.start()
            self.addCleanup(server.stop)

            with self.assertRaises(SignUpError):
                sign_up_user("127.0.0.1", server.port, "elif", "parola123", confirm="parola123", mode="insecure")
            self.assertFalse(server.users.is_registered("elif"))
            self.assertEqual(_connected_after_close(server), [])

    def test_signup_secure_with_ecdh_and_dh(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            server = RelayServer(
                ServerConfig(
                    host="127.0.0.1",
                    port=0,
                    mode="secure",
                    received_dir=root / "received",
                    users_file=root / "users.json",
                )
            )
            server.start()
            self.addCleanup(server.stop)

            r1 = sign_up_user(
                "127.0.0.1",
                server.port,
                "elif",
                "parola123", confirm="parola123",
                mode="secure",
                kex_algorithm=KeyExchangeAlgorithm.ECDH,
            )
            r2 = sign_up_user(
                "127.0.0.1",
                server.port,
                "didem",
                "parola456", confirm="parola456",
                mode="secure",
                kex_algorithm=KeyExchangeAlgorithm.DH_2048,
            )
            self.assertEqual(r1["username"], "elif")
            self.assertEqual(r2["username"], "didem")
            with tls.connect("127.0.0.1", server.port) as sock:
                pending, _ = client_key(sock, "Ada", "test123")
                recovered, confirm = client_key(sock, "ada", "test123")
                self.assertEqual(public_hex(pending), public_hex(recovered))
                confirm()
                key, save = client_key(sock, "Elif", "parola123")
                self.assertIsNone(save)
                self.assertEqual(public_hex(key), server.users.signing_key("elif"))
                with self.assertRaises(ValueError):
                    client_key(sock, "elif", "wrong")
                with self.assertRaises(UserRegistrationError):
                    server.users.bind_signing_key("elif", server.users.signing_key("didem"))
            self.assertEqual(server.users.list_usernames(), ["didem", "elif"])
            self.assertEqual(_connected_after_close(server), [])


if __name__ == "__main__":
    unittest.main()
