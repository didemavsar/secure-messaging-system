"""Tek portta iki mod: modu istemci seçer (TLS ile güvenli, düz bağlantıyla demo)."""
from pathlib import Path
import socket
import tempfile
import unittest

from server.config import ServerConfig
from server.protocol import MessageType, encode_frame, read_frame
from server.relay_server import RelayServer
from tests.auth_helpers import logged_in, request, setup_tls


class DualModeTests(unittest.TestCase):
    def setUp(self) -> None:
        setup_tls(self)
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        self.demo = RelayServer(ServerConfig(mode="insecure", host="127.0.0.1", port=0,
                                             received_dir=root / "demo"))
        self.server = RelayServer(ServerConfig(mode="secure", host="127.0.0.1", port=0,
                                               received_dir=root / "server"), demo=self.demo)
        self.server.start()
        self.addCleanup(self.server.stop)

    def plain(self, name: str) -> socket.socket:
        sock = socket.create_connection(("127.0.0.1", self.server.port), timeout=10)
        self.addCleanup(sock.close)
        reply = request(sock, MessageType.REGISTER, client_id=name)
        self.assertEqual(reply["type"], MessageType.ACK, reply)
        self.assertEqual(reply["mode"], "insecure")
        return sock

    def test_both_modes_on_same_port(self) -> None:
        secure = logged_in(self.server.port, "Ada")
        self.addCleanup(secure.close)
        ece, zeynep = self.plain("Ece"), self.plain("Zeynep")
        self.assertEqual(self.server.connected_client_ids(), ["Ada"])
        self.assertEqual(self.demo.connected_client_ids(), ["Ece", "Zeynep"])

        ece.sendall(encode_frame({"type": MessageType.TEXT, "target": "Zeynep",
                                  "mode": "INSECURE", "msg_id": "m"}, b"selam"))
        header, payload = read_frame(zeynep)
        self.assertEqual((header["sender"], payload), ("Ece", b"selam"))

    def test_demo_cannot_reach_secure_users(self) -> None:
        secure = logged_in(self.server.port, "Ada")
        self.addCleanup(secure.close)
        ece = self.plain("Ece")
        reply = request(ece, MessageType.LIST_CLIENTS)
        self.assertEqual(reply["connected_clients"], ["Ece"])
        ece.sendall(encode_frame({"type": MessageType.TEXT, "target": "Ada",
                                  "mode": "INSECURE", "msg_id": "x"}, b"gizli?"))
        reply, _ = read_frame(ece)
        self.assertEqual(reply["type"], MessageType.ERROR)

    def test_demo_has_no_accounts(self) -> None:
        sock = socket.create_connection(("127.0.0.1", self.server.port), timeout=10)
        self.addCleanup(sock.close)
        reply = request(sock, MessageType.LOGIN, username="Ada", password="test123")
        self.assertEqual(reply["code"], "DEMO_ONLY")

    def test_demo_must_be_insecure(self) -> None:
        with self.assertRaises(ValueError):
            RelayServer(ServerConfig(mode="secure"), demo=self.server)


if __name__ == "__main__":
    unittest.main()
