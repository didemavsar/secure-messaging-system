import os
import ssl
import unittest
from unittest.mock import patch

from server import tls
from server.config import ServerConfig
from server.relay_server import RelayServer
from server.users import UserRegistry
from tests.auth_helpers import setup_tls, request


class AuthTests(unittest.TestCase):
    def setUp(self):
        setup_tls(self)
        self.root = tls.paths()[0].parent
        self.server = RelayServer(ServerConfig(host="127.0.0.1", port=0, mode="secure",
                                               received_dir=self.root / "files"))
        self.server.start()
        self.addCleanup(self.server.stop)
        self.sock = self.connect()

    def connect(self):
        sock = tls.connect("127.0.0.1", self.server.port)
        self.addCleanup(sock.close)
        return sock

    def register(self, user="Ada", password="test123", confirm="test123"):
        return request(self.sock, "REGISTER", username=user, password=password, confirm=confirm)

    def test_registration_and_session(self):
        self.assertEqual(self.register(" ")["code"], "INVALID_USERNAME")
        self.assertEqual(self.register("Ada", "    ", "    ")["code"], "INVALID_PASSWORD")
        self.assertEqual(self.register(confirm="wrong")["code"], "PASSWORD_MISMATCH")
        self.assertEqual(self.register()["type"], "ACK")
        self.assertEqual(self.register("ADA")["code"], "USERNAME_TAKEN")
        self.assertEqual(self.server.connected_client_ids(), [])
        self.assertEqual(request(self.sock, "HISTORY")["code"], "LOGIN_REQUIRED")
        for name in ("Ada", "Bora"):
            reply = request(self.sock, "LOGIN", username=name, password="wrong")
            self.assertEqual(reply["detail"], "Kullanıcı adı veya şifre hatalı")
        fields = dict(username="ada", password="test123")
        self.assertEqual(request(self.sock, "LOGIN", **fields)["client_id"], "Ada")
        self.assertEqual(request(self.sock, "REGISTER", client_id="Bora")["code"], "ALREADY_LOGGED_IN")
        other = self.connect()
        self.assertEqual(request(other, "LOGIN", **fields)["code"], "REGISTER_FAILED")
        self.assertEqual(request(self.sock, "LOGOUT")["type"], "ACK")
        self.assertEqual(request(other, "LOGIN", **fields)["client_id"], "Ada")

    def test_no_access_before_login(self):
        for action in ("TEXT", "PDF", "FILE_START", "FILE_CHUNK", "FILE_END", "GROUP_TEXT",
                       "GROUP_PDF", "CREATE_GROUP", "LIST_GROUPS", "ADD_MEMBER", "SET_ADMIN",
                       "LIST_CLIENTS", "HISTORY", "KEY_EXCHANGE_INIT"):
            with self.subTest(action=action):
                self.assertEqual(request(self.sock, action, sender="Ada")["code"], "LOGIN_REQUIRED")

    def test_limit_survives_reconnect(self):
        for _ in range(5):
            self.assertEqual(request(self.sock, "LOGIN", username="Ada", password="wrong")["code"],
                             "INVALID_LOGIN")
        self.assertEqual(request(self.connect(), "LOGIN", username="Ada", password="wrong")["code"],
                         "RATE_LIMIT")

    def test_untrusted_certificate(self):
        with patch.dict(os.environ, SMS_TLS_CERT=str(self.root / "other.crt"),
                        SMS_TLS_KEY=str(self.root / "other.key")):
            tls.provision()
            with self.assertRaises(ssl.SSLCertVerificationError):
                self.connect()

    def test_existing_peppered_record(self):
        path = self.root / "legacy.json"
        UserRegistry(path, pepper="one").register_user("Ada", "test123")
        original = path.read_bytes()
        self.assertEqual(UserRegistry(path, pepper="one").authenticate("ada", "test123"), "Ada")
        self.assertIsNone(UserRegistry(path, pepper="two").authenticate("ada", "test123"))
        self.assertEqual(path.read_bytes(), original)
