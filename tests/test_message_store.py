import json
from pathlib import Path
import socket
import tempfile
import time
import unittest
from tests.auth_helpers import setup_tls, logged_in, signed
from crypto.signatures import verify_history

from crypto.key_exchange import (
    decrypt_frame_payload,
    encrypt_frame_payload,
    process_key_exchange_challenge,
)
from server.config import ServerConfig
from server.message_store import MessageStore
from server.protocol import MessageType, encode_frame, read_frame
from server.relay_server import RelayServer


def _send_direct(store: MessageStore, sender: str, target: str, body: str, delivered: bool) -> int:
    return store.save(sender, body, {target: (sender, delivered), sender: (target, True)})


class MessageStoreTests(unittest.TestCase):
    def setUp(self) -> None:
        self.store = MessageStore(limit=10)

    def tearDown(self) -> None:
        self.store.close()

    def test_keeps_only_last_ten_delivered(self) -> None:
        for i in range(25):
            _send_direct(self.store, "ada", "ece", f"m{i}", delivered=True)
        self.assertEqual(self.store.count("ece"), (10, 0))
        self.assertEqual(self.store.count("ada"), (10, 0))

        history = self.store.fetch_history("ece")
        self.assertEqual([m["body"] for m in history], [f"m{i}" for i in range(15, 25)])
        self.assertFalse(any(m["unread"] for m in history))

    def test_limit_is_applied_per_chat(self) -> None:
        # Ece-Ada sohbetinde 20 mesaj, Ece-Can sohbetinde 3 mesaj, Ece'nin grubunda 12 mesaj.
        for i in range(20):
            _send_direct(self.store, "ada", "ece", f"ada{i}", delivered=True)
        for i in range(3):
            _send_direct(self.store, "can", "ece", f"can{i}", delivered=True)
        for i in range(12):
            self.store.save("ada", f"grup{i}", {"ece": ("g1", True), "ada": ("g1", True)}, is_group=True)

        # 10'dan fazla olan sohbetler 10'a iner, 3 mesajlı sohbetin hepsi kalır.
        self.assertEqual(self.store.count("ece", "ada"), (10, 0))
        self.assertEqual(self.store.count("ece", "can"), (3, 0))
        self.assertEqual(self.store.count("ece", "g1"), (10, 0))
        self.assertEqual(self.store.count("can", "ece"), (3, 0))

        history = self.store.fetch_history("ece")
        by_chat: dict[str, list[str]] = {}
        for m in history:
            by_chat.setdefault(m["chat"], []).append(m["body"])
        self.assertEqual(by_chat["ada"], [f"ada{i}" for i in range(10, 20)])
        self.assertEqual(by_chat["can"], ["can0", "can1", "can2"])
        self.assertEqual(by_chat["g1"], [f"grup{i}" for i in range(2, 12)])

    def test_offline_messages_in_one_chat_do_not_delete_other_chats(self) -> None:
        for i in range(4):
            _send_direct(self.store, "can", "ece", f"can{i}", delivered=True)
        for i in range(5):
            _send_direct(self.store, "ada", "ece", f"eski{i}", delivered=True)
        # Ada'dan çevrim dışıyken 15 mesaj gelir.
        for i in range(15):
            _send_direct(self.store, "ada", "ece", f"yeni{i}", delivered=False)

        history = self.store.fetch_history("ece")
        self.assertEqual(len(history), 4 + 5 + 15)
        # Teslimden sonra Ada sohbeti 10'a iner, Can sohbeti olduğu gibi kalır.
        self.assertEqual(self.store.count("ece", "ada"), (10, 0))
        self.assertEqual(self.store.count("ece", "can"), (4, 0))

    def test_offline_messages_beyond_ten_are_all_kept(self) -> None:
        for i in range(20):
            _send_direct(self.store, "ada", "ece", f"eski{i}", delivered=True)
        # Ece çevrim dışıyken 16 mesaj gelir: hepsi tutulur, ondan önceki 10 da kalır.
        for i in range(16):
            _send_direct(self.store, "ada", "ece", f"yeni{i}", delivered=False)
        self.assertEqual(self.store.count("ece"), (10, 16))

        history = self.store.fetch_history("ece")
        bodies = [m["body"] for m in history]
        self.assertEqual(bodies, [f"eski{i}" for i in range(10, 20)] + [f"yeni{i}" for i in range(16)])
        self.assertEqual(sum(m["unread"] for m in history), 16)

        # Teslimden sonra yalnız son 10 mesaj kalır, geri kalanı silinir.
        self.assertEqual(self.store.count("ece"), (10, 0))
        again = self.store.fetch_history("ece")
        self.assertEqual([m["body"] for m in again], [f"yeni{i}" for i in range(6, 16)])
        self.assertFalse(any(m["unread"] for m in again))

    def test_group_message_shares_one_id(self) -> None:
        msg_id = self.store.save(
            "ada",
            "selam grup",
            {"ece": ("g1", False), "can": ("g1", True), "ada": ("g1", True)},
            is_group=True,
        )
        [ece] = self.store.fetch_history("ece")
        [can] = self.store.fetch_history("can")
        self.assertEqual(ece["id"], msg_id)
        self.assertEqual(can["id"], msg_id)
        self.assertTrue(ece["unread"])
        self.assertFalse(can["unread"])
        self.assertTrue(ece["is_group"])
        self.assertEqual(ece["chat"], "g1")

    def test_persists_on_disk(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "db" / "messages.sqlite3"
            first = MessageStore(path)
            first.add_user("ece")
            _send_direct(first, "ada", "ece", "kalıcı", delivered=False)
            first.close()

            second = MessageStore(path)
            try:
                self.assertTrue(second.is_known_user("ece"))
                [message] = second.fetch_history("ece")
                self.assertEqual(message["body"], "kalıcı")
                self.assertTrue(message["unread"])
            finally:
                second.close()


def _register(port: int, name: str) -> socket.socket:
    sock = socket.create_connection(("127.0.0.1", port), timeout=5.0)
    sock.sendall(encode_frame({"type": MessageType.REGISTER, "client_id": name, "msg_id": f"reg-{name}"}))
    header, _ = read_frame(sock)
    assert header["type"] == MessageType.ACK, header
    return sock


def _wait_offline(server: RelayServer, name: str) -> None:
    # Kapanan bağlantıyı sunucunun fark etmesini bekle.
    deadline = time.monotonic() + 3
    while name in server.connected_client_ids():
        assert time.monotonic() < deadline, name
        time.sleep(0.02)


def _history(sock: socket.socket, aes_key: bytes | None = None) -> tuple[dict, list[dict]]:
    sock.sendall(encode_frame({"type": MessageType.HISTORY, "msg_id": "hist"}))
    header, payload = read_frame(sock)
    assert header["type"] == MessageType.ACK and header["action"] == MessageType.HISTORY, header
    if aes_key is not None:
        assert header["mode"] == "SECURE"
        payload = decrypt_frame_payload(aes_key, header, payload)
    return header, json.loads(payload)["messages"]


class InsecureServerHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.server = RelayServer(
            ServerConfig(
                host="127.0.0.1",
                port=0,
                mode="insecure",
                received_dir=Path(self._tmp.name) / "files",
                db_path=Path(self._tmp.name) / "messages.sqlite3",
            )
        )
        self.server.start()
        self.port = self.server.port

    def tearDown(self) -> None:
        self.server.stop()
        self.server.messages.close()
        self._tmp.cleanup()

    def _text(self, sock: socket.socket, target: str, body: str, msg_id: str) -> None:
        sock.sendall(
            encode_frame(
                {"type": MessageType.TEXT, "target": target, "mode": "INSECURE", "msg_id": msg_id},
                body.encode("utf-8"),
            )
        )

    def test_offline_user_receives_unread_plus_previous_ten(self) -> None:
        ada = _register(self.port, "Ada")
        ece = _register(self.port, "Ece")
        try:
            for i in range(12):
                self._text(ada, "Ece", f"canlı {i}", f"c{i}")
                relayed, payload = read_frame(ece)
                self.assertEqual(payload.decode(), f"canlı {i}")
                self.assertIn("message_id", relayed)
                ack, _ = read_frame(ada)
                self.assertEqual(ack["relayed_to"], ["Ece"])
                self.assertEqual(ack["stored_for"], [])
        finally:
            ece.close()

        _wait_offline(self.server, "Ece")

        try:
            for i in range(15):
                self._text(ada, "Ece", f"çevrim dışı {i}", f"o{i}")
                ack, _ = read_frame(ada)
                self.assertEqual(ack["type"], MessageType.ACK, ack)
                self.assertEqual(ack["relayed_to"], [])
                self.assertEqual(ack["stored_for"], ["Ece"])

            ece = _register(self.port, "Ece")
            try:
                header, messages = _history(ece)
                self.assertEqual(header["count"], 25)
                self.assertEqual(header["unread"], 15)
                bodies = [m["body"] for m in messages]
                self.assertEqual(
                    bodies,
                    [f"canlı {i}" for i in range(2, 12)] + [f"çevrim dışı {i}" for i in range(15)],
                )
                self.assertTrue(all(m["chat"] == "Ada" and m["sender"] == "Ada" for m in messages))

                # İkinci istekte yalnız son 10 mesaj kalmıştır.
                _, again = _history(ece)
                self.assertEqual([m["body"] for m in again], [f"çevrim dışı {i}" for i in range(5, 15)])
                self.assertEqual(self.server.messages.count("Ece"), (10, 0))
            finally:
                ece.close()

            # Gönderenin kendi kopyası da son 10 mesajla sınırlıdır.
            _, own = _history(ada)
            self.assertEqual(len(own), 10)
            self.assertTrue(all(m["sender"] == "Ada" and m["chat"] == "Ece" for m in own))
        finally:
            ada.close()

    def test_unknown_user_is_rejected_and_not_stored(self) -> None:
        ada = _register(self.port, "Ada")
        try:
            self._text(ada, "kimse", "boşa", "x")
            err, _ = read_frame(ada)
            self.assertEqual(err["type"], MessageType.ERROR)
            self.assertEqual(err["code"], "NO_TARGET_CLIENT")
            self.assertEqual(self.server.messages.count("kimse"), (0, 0))
        finally:
            ada.close()

    def test_signed_up_user_can_receive_offline_message(self) -> None:
        # "Üye Ol" ile kayıt olmuş ama hiç bağlanmamış kullanıcı.
        self.server.users.register_user("Elif", "sifre123")
        ada = _register(self.port, "Ada")
        try:
            self._text(ada, "Elif", "hoş geldin", "w")
            ack, _ = read_frame(ada)
            self.assertEqual(ack["type"], MessageType.ACK, ack)
            self.assertEqual(ack["stored_for"], ["Elif"])
        finally:
            ada.close()
        elif_sock = _register(self.port, "Elif")
        try:
            _, messages = _history(elif_sock)
            self.assertEqual([m["body"] for m in messages], ["hoş geldin"])
        finally:
            elif_sock.close()

    def test_group_message_is_stored_for_offline_member(self) -> None:
        ada = _register(self.port, "Ada")
        ece = _register(self.port, "Ece")
        try:
            ada.sendall(encode_frame({"type": MessageType.CREATE_GROUP, "group_name": "Proje"}))
            group, _ = read_frame(ada)
            group_id = group["group_id"]
            ada.sendall(encode_frame({"type": MessageType.ADD_MEMBER, "group_id": group_id, "member_id": "Ece"}))
            read_frame(ada)
            read_frame(ece)  # GROUP_NOTIFY
        finally:
            ece.close()
        _wait_offline(self.server, "Ece")

        try:
            ada.sendall(
                encode_frame(
                    {"type": MessageType.GROUP_TEXT, "group_id": group_id, "mode": "INSECURE", "msg_id": "g"},
                    "grup notu".encode("utf-8"),
                )
            )
            ack, _ = read_frame(ada)
            self.assertEqual(ack["type"], MessageType.ACK, ack)
            self.assertEqual(ack["stored_for"], ["Ece"])

            ece = _register(self.port, "Ece")
            try:
                _, messages = _history(ece)
                self.assertEqual(len(messages), 1)
                self.assertTrue(messages[0]["is_group"])
                self.assertTrue(messages[0]["unread"])
                self.assertEqual(messages[0]["chat"], group_id)
                self.assertEqual(messages[0]["body"], "grup notu")
            finally:
                ece.close()
        finally:
            ada.close()


class SecureServerHistoryTests(unittest.TestCase):
    def setUp(self) -> None:
        setup_tls(self)
        self._tmp = tempfile.TemporaryDirectory()
        self.server = RelayServer(
            ServerConfig(host="127.0.0.1", port=0, mode="secure", users_file=Path(self._tmp.name) / "users.json", received_dir=Path(self._tmp.name))
        )
        self.server.start()
        self.port = self.server.port

    def tearDown(self) -> None:
        self.server.stop()
        self._tmp.cleanup()

    def _kex(self, sock: socket.socket) -> bytes:
        sock.sendall(encode_frame({"type": MessageType.KEY_EXCHANGE_INIT, "algorithm": "ECDH", "msg_id": "k"}))
        challenge, _ = read_frame(sock)
        key, fields = process_key_exchange_challenge(challenge, algorithm="ECDH")
        sock.sendall(encode_frame({"type": MessageType.KEY_EXCHANGE_FINISH, "msg_id": "k", **fields}))
        ack, _ = read_frame(sock)
        assert ack["type"] == MessageType.ACK, ack
        return key

    def test_history_requires_key_exchange_and_is_encrypted(self) -> None:
        ada = logged_in(self.port, "Ada")
        ece = logged_in(self.port, "Ece")
        ece.close()
        try:
            ada_key = self._kex(ada)
            header = {"type": MessageType.TEXT, "target": "Ece", "msg_id": "s"}
            _wait_offline(self.server, "Ece")
            ada.sendall(encode_frame(*encrypt_frame_payload(ada_key, signed(ada, header, b"gizli not"), b"gizli not")))
            ack, _ = read_frame(ada)
            self.assertEqual(ack["stored_for"], ["Ece"])

            ece = logged_in(self.port, "Ece")
            try:
                ece.sendall(encode_frame({"type": MessageType.HISTORY, "msg_id": "early"}))
                err, _ = read_frame(ece)
                self.assertEqual(err["code"], "KEY_EXCHANGE_REQUIRED")

                ece_key = self._kex(ece)
                ece.sendall(encode_frame({"type": MessageType.HISTORY, "msg_id": "hist"}))
                header, raw = read_frame(ece)
                self.assertNotIn("gizli not".encode("utf-8"), raw)
                messages = json.loads(decrypt_frame_payload(ece_key, header, raw))["messages"]
                self.assertEqual([m["body"] for m in messages], ["gizli not"])
                verify_history(messages[0], "Ece")
                with self.assertRaises(ValueError):
                    verify_history(dict(messages[0], body="changed"), "Ece")
                self.assertTrue(messages[0]["unread"])
            finally:
                ece.close()
        finally:
            ada.close()


if __name__ == "__main__":
    unittest.main()
