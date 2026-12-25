import os
from pathlib import Path
from queue import Queue
import tempfile
import time
import unittest
from tests.auth_helpers import setup_tls

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication

from client.connection import Connection
from client.gui import Client
from client.main import handle_line, parse_kex_choice
from client.message_handler import MessageHandler
from crypto.key_exchange import (
    SUPPORTED_KEX_ALGORITHMS,
    decrypt_frame_payload,
    encrypt_frame_payload,
    process_key_exchange_challenge,
)
from server.config import ServerConfig
from server.protocol import KeyExchangeAlgorithm, MessageType as M, encode_frame
from server.relay_server import RelayServer
from server.security import SecurityError, finish_server_key_exchange, start_server_key_exchange


class KeyExchangeUnitTests(unittest.TestCase):
    def test_all_kex_algorithms_match_server_key(self) -> None:
        for algo in SUPPORTED_KEX_ALGORITHMS:
            pending = start_server_key_exchange(algo)
            challenge = {"type": M.KEY_EXCHANGE_CHALLENGE, **pending.challenge_fields}
            pending.challenge_bytes = len(encode_frame(challenge))

            client_key, finish_fields = process_key_exchange_challenge(challenge)
            finish_bytes = len(encode_frame({"type": M.KEY_EXCHANGE_FINISH, **finish_fields}))
            server_key, metrics = finish_server_key_exchange(pending, finish_fields, finish_bytes)

            self.assertEqual(len(client_key), 16)
            self.assertEqual(client_key, server_key)
            self.assertEqual(metrics["algorithm"], algo)

    def test_frame_payload_encrypt_decrypt_roundtrip(self) -> None:
        key = os.urandom(16)
        plaintext = "ECC ve Diffie-Hellman ile şifreli Türkçe veri!".encode("utf-8")
        header, ciphertext = encrypt_frame_payload(key, {"type": M.TEXT}, plaintext)
        self.assertNotEqual(ciphertext, plaintext)
        self.assertEqual(decrypt_frame_payload(key, header, ciphertext, from_server=False), plaintext)

    def test_rejects_invalid_dh_challenge_and_missing_nonce(self) -> None:
        with self.assertRaises(SecurityError):
            process_key_exchange_challenge(
                {
                    "type": M.KEY_EXCHANGE_CHALLENGE,
                    "algorithm": KeyExchangeAlgorithm.DH_2048,
                    "p": "ff",
                    "g": 2,
                    "server_public_y": "1",
                }
            )
        with self.assertRaises(SecurityError):
            decrypt_frame_payload(os.urandom(16), "", b"abc")

    def test_parse_kex_choice(self) -> None:
        self.assertEqual(parse_kex_choice(""), KeyExchangeAlgorithm.ECDH)
        self.assertEqual(parse_kex_choice("1"), KeyExchangeAlgorithm.ECDH)
        self.assertEqual(parse_kex_choice("ecc"), KeyExchangeAlgorithm.ECDH)
        self.assertEqual(parse_kex_choice("2"), KeyExchangeAlgorithm.DH_2048)
        self.assertEqual(parse_kex_choice("dh"), KeyExchangeAlgorithm.DH_2048)
        self.assertEqual(parse_kex_choice("3"), KeyExchangeAlgorithm.RSA_2048)
        self.assertEqual(parse_kex_choice("4"), KeyExchangeAlgorithm.ML_KEM_768)
        self.assertIsNone(parse_kex_choice("unknown"))


class ClientSecureIntegrationTests(unittest.TestCase):
    def setUp(self) -> None:
        setup_tls(self)
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.root = Path(self._tmp.name)
        self.server = RelayServer(
            ServerConfig(
                host="127.0.0.1",
                port=0,
                mode="secure",
                received_dir=self.root / "server",
            )
        )
        for name in ("Ada", "Ece"):
            self.server.users.register_user(name, "test123")
        self.server.start()
        self.addCleanup(self.server.stop)

    def _drain_until(self, conn: Connection, state: MessageHandler, pred, timeout: float = 8.0) -> list[str]:
        messages: list[str] = []
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if pred():
                return messages
            kind, data = conn.events.get(timeout=timeout)
            if kind == "pdf":
                messages.append(data)
            elif kind == "packet":
                msg = state.handle_packet(*data)
                if msg:
                    messages.append(msg)
            else:
                self.fail(f"Beklenmeyen olay: {kind} {data}")
        self.fail("Zaman aşımı")

    def test_cli_handler_ecdh_and_dh_secure_text_and_pdf(self) -> None:
        clients: dict[str, tuple[MessageHandler, Connection]] = {}
        for name, algo in (("Ada", KeyExchangeAlgorithm.ECDH), ("Ece", KeyExchangeAlgorithm.DH_2048)):
            conn = Connection("127.0.0.1", self.server.port, Queue())
            self.addCleanup(conn.close)
            state = MessageHandler(kex_algorithm=algo)
            state.files.folder = self.root / name
            self.addCleanup(state.files.close)
            clients[name] = (state, conn)

            state.request(conn, M.LOGIN, username=name, password="test123")
            self._drain_until(conn, state, lambda: state.username == name)
            self.assertEqual(state.server_mode, "secure")

            state.start_key_exchange(conn, algo)
            self._drain_until(conn, state, lambda: state.aes_key is not None)
            self.assertEqual(state.kex_algorithm, algo)

        ada_state, ada_conn = clients["Ada"]
        ece_state, ece_conn = clients["Ece"]
        self.assertNotEqual(ada_state.aes_key, ece_state.aes_key)

        handle_line("/to Ece", ada_state, ada_conn)
        handle_line("Gizli ECC -> DH mesajı", ada_state, ada_conn)
        ada_msgs = self._drain_until(ada_conn, ada_state, lambda: not ada_state.pending)
        self.assertTrue(any("[ACK]" in m for m in ada_msgs))

        ece_msgs = []
        deadline = time.monotonic() + 5.0
        while time.monotonic() < deadline and not any("Gizli ECC -> DH mesajı" in m for m in ece_msgs):
            kind, data = ece_conn.events.get(timeout=2.0)
            if kind == "packet":
                out = ece_state.handle_packet(*data)
                if out:
                    ece_msgs.append(out)
        self.assertTrue(any("Ada: Gizli ECC -> DH mesajı" in m for m in ece_msgs))

        pdf_path = self.root / "secure_doc.pdf"
        pdf_bytes = b"%PDF-1.4\n" + b"S" * (2 * 1024 * 1024) + b"\n%%EOF"
        pdf_path.write_bytes(pdf_bytes)
        handle_line(f'/pdf "{pdf_path}"', ada_state, ada_conn)

        ada_pdf_msgs = self._drain_until(
            ada_conn,
            ada_state,
            lambda: ada_state.files.upload is not None and ada_state.files.upload.cancel.is_set(), timeout=120,
        )
        self.assertTrue(any("[ACK] Sunucu PDF'yi doğruladı" in m for m in ada_pdf_msgs))

        ece_pdf_msgs = self._drain_until(
            ece_conn,
            ece_state,
            lambda: bool(list((self.root / "Ece").glob("*.pdf"))), timeout=120,
        )
        self.assertTrue(any("SHA-256 doğrulandı" in m for m in ece_pdf_msgs))
        self.assertEqual([p.read_bytes() for p in (self.root / "Ece").glob("*.pdf")], [pdf_bytes])

    def test_gui_ecdh_and_dh_secure_messaging(self) -> None:
        app = QApplication.instance() or QApplication([])
        windows: list[Client] = []

        def wait_for(check):
            limit = time.monotonic() + 8.0
            while not check():
                app.processEvents()
                time.sleep(0.01)
                self.assertLess(time.monotonic(), limit, [w.warning.text() for w in windows])

        for name, algo in (("Ada", KeyExchangeAlgorithm.ECDH), ("Ece", KeyExchangeAlgorithm.DH_2048)):
            win = Client()
            windows.append(win)
            self.addCleanup(win.close)
            win.user.setText(name)
            win.password.setText("test123")
            win.port.setText(str(self.server.port))
            win.kex_algo.setCurrentText(algo)
            win.join.click()
            win.files.folder = self.root / f"gui_{name}"
            wait_for(lambda w=win: w.currentIndex() == 1)
            self.assertIsNotNone(win.aes_key)
            self.assertIn(algo, win.sec_badge.text())

        ada_win, ece_win = windows
        ada_win.commands.put("list")
        wait_for(lambda: ada_win.people.count() == 1)
        ada_win.people.setCurrentRow(0)
        wait_for(ada_win.submit.isEnabled)
        ada_win.input.setText("GUI üzerinden ECDH -> DH-2048 güvenli mesaj")
        ada_win.submit.click()
        wait_for(lambda: ece_win.history["Ada"] and "İletildi" in ada_win.history["Ece"][0][3])
        self.assertEqual(ece_win.history["Ada"][0][1], "GUI üzerinden ECDH -> DH-2048 güvenli mesaj")


if __name__ == "__main__":
    unittest.main()
