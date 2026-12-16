import json
from pathlib import Path
import tempfile
import time
import unittest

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
            self.assertEqual(saved["hash_algorithm"], "PBKDF2-HMAC-SHA256+AES-128-CBC")
            self.assertTrue(saved["iv"])
            self.assertTrue(saved["sealed_hash"])

            registry.register_user("ayse", "gizli123")
            saved_ayse = json.loads(users_path.read_text(encoding="utf-8"))["ayse"]
            self.assertNotEqual(saved["salt"], saved_ayse["salt"])
            self.assertNotEqual(saved["sealed_hash"], saved_ayse["sealed_hash"])

            reloaded = UserRegistry(users_path)
            self.assertTrue(reloaded.is_registered("ELIF"))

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

            result = sign_up_user("127.0.0.1", server.port, "elif", "parola123", mode="insecure")
            self.assertEqual(result["username"], "elif")
            self.assertTrue(server.users.is_registered("elif"))
            self.assertEqual(_connected_after_close(server), [])

            with self.assertRaises(SignUpError) as dup_ctx:
                sign_up_user("127.0.0.1", server.port, "elif", "parola456", mode="insecure")
            self.assertEqual(dup_ctx.exception.code, "USERNAME_TAKEN")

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
                "parola123",
                mode="secure",
                kex_algorithm=KeyExchangeAlgorithm.ECDH,
            )
            r2 = sign_up_user(
                "127.0.0.1",
                server.port,
                "didem",
                "parola456",
                mode="secure",
                kex_algorithm=KeyExchangeAlgorithm.DH_2048,
            )
            self.assertEqual(r1["username"], "elif")
            self.assertEqual(r2["username"], "didem")
            self.assertEqual(server.users.list_usernames(), ["didem", "elif"])
            self.assertEqual(_connected_after_close(server), [])


if __name__ == "__main__":
    unittest.main()
