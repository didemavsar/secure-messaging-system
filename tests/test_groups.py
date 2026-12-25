import hashlib
from pathlib import Path
import socket
import tempfile
import unittest

from client.message_handler import MessageHandler
from server.config import ServerConfig
from server.protocol import MessageType, encode_frame, read_frame
from server.relay_server import RelayServer


SAMPLE_PDF = (
    b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n" * 1600
)


def _connect(host: str, port: int, client_id: str) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=5.0)
    sock.sendall(encode_frame({"type": MessageType.REGISTER, "client_id": client_id}))
    ack_h, _ = read_frame(sock)
    assert ack_h["type"] == MessageType.ACK
    assert ack_h["client_id"] == client_id
    return sock


class GroupMessagingTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.received_dir = Path(self._tmp_dir.name)
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            mode="insecure",
            received_dir=self.received_dir,
        )
        self.server = RelayServer(config)
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        self._tmp_dir.cleanup()

    def test_admin_permissions(self):
        from server.groups import GroupError, GroupManager

        groups = GroupManager()
        gid = groups.create_group("Proje", "Ada").group_id
        groups.add_member(gid, "Ada", "Ece")
        for actor, target, enabled, code in [
            ("Ece", "Ece", True, "NOT_ADMIN"),
            ("Ada", "Ada", False, "LAST_ADMIN"),
            ("Ada", "Umut", True, "INVALID_ROLE"),
        ]:
            with self.assertRaises(GroupError) as error:
                groups.set_admin(gid, actor, target, enabled)
            self.assertEqual(error.exception.code, code)
        groups.set_admin(gid, "Ada", "Ece", True)
        result = groups.set_admin(gid, "Ece", "Ada", False)
        self.assertEqual(result.admins, ["Ece"])

    def test_create_group_add_member_and_validations(self) -> None:
        c1 = _connect("127.0.0.1", self.server.port, "ali")
        c2 = _connect("127.0.0.1", self.server.port, "ayse")
        c3 = _connect("127.0.0.1", self.server.port, "mehmet")
        try:
            c1.sendall(
                encode_frame(
                    {"type": MessageType.CREATE_GROUP, "group_name": "KriptoGrubu", "msg_id": "cg-1"}
                )
            )
            ack, _ = read_frame(c1)
            self.assertEqual(ack["type"], MessageType.ACK)
            self.assertEqual(ack["action"], MessageType.CREATE_GROUP)
            self.assertEqual(ack["group_name"], "KriptoGrubu")
            self.assertEqual(ack["members"], ["ali"])
            group_id = ack["group_id"]

            # Aynı isimde ikinci grup reddedilmeli
            c2.sendall(
                encode_frame(
                    {"type": MessageType.CREATE_GROUP, "group_name": "kriptogrubu", "msg_id": "cg-2"}
                )
            )
            dup_err, _ = read_frame(c2)
            self.assertEqual(dup_err["type"], MessageType.ERROR)
            self.assertEqual(dup_err["code"], "GROUP_EXISTS")

            # Üye olmayan kullanıcı kişi ekleyememeli
            c2.sendall(
                encode_frame(
                    {"type": MessageType.ADD_MEMBER, "group_id": group_id, "member_id": "ayse"}
                )
            )
            not_mem_err, _ = read_frame(c2)
            self.assertEqual(not_mem_err["code"], "NOT_GROUP_MEMBER")

            # ali -> ayse'yi ekler
            c1.sendall(
                encode_frame(
                    {"type": MessageType.ADD_MEMBER, "group_id": group_id, "member_id": "ayse", "msg_id": "am-1"}
                )
            )
            add_ack, _ = read_frame(c1)
            self.assertEqual(add_ack["action"], MessageType.ADD_MEMBER)
            self.assertEqual(add_ack["members"], ["ali", "ayse"])

            notify_c2, _ = read_frame(c2)
            self.assertEqual(notify_c2["type"], MessageType.GROUP_NOTIFY)
            self.assertEqual(notify_c2["member_id"], "ayse")
            self.assertEqual(notify_c2["added_by"], "ali")

            # Mükerrer ekleme ve olmayan kullanıcı reddedilmeli
            c1.sendall(
                encode_frame(
                    {"type": MessageType.ADD_MEMBER, "group_id": group_id, "member_id": "ayse"}
                )
            )
            already_err, _ = read_frame(c1)
            self.assertEqual(already_err["code"], "ALREADY_IN_GROUP")

            c1.sendall(
                encode_frame(
                    {"type": MessageType.ADD_MEMBER, "group_id": group_id, "member_id": "yok_boyle_biri"}
                )
            )
            missing_err, _ = read_frame(c1)
            self.assertEqual(missing_err["code"], "USER_NOT_FOUND")

            # Üçüncü üye eklenir
            c2.sendall(
                encode_frame(
                    {"type": MessageType.ADD_MEMBER, "group_id": group_id, "member_id": "mehmet"}
                )
            )
            _ = read_frame(c2)  # ADD_MEMBER ACK
            n1, _ = read_frame(c1)
            n3, _ = read_frame(c3)
            self.assertEqual(n1["type"], MessageType.GROUP_NOTIFY)
            self.assertEqual(n3["type"], MessageType.GROUP_NOTIFY)

            c3.sendall(encode_frame({"type": MessageType.LIST_GROUPS}))
            lg_ack, _ = read_frame(c3)
            self.assertEqual(len(lg_ack["groups"]), 1)
            self.assertEqual(lg_ack["groups"][0]["members"], ["ali", "ayse", "mehmet"])
        finally:
            c1.close()
            c2.close()
            c3.close()

    def test_group_text_and_pdf_relay_and_membership_check(self) -> None:
        c1 = _connect("127.0.0.1", self.server.port, "ali")
        c2 = _connect("127.0.0.1", self.server.port, "ayse")
        c3 = _connect("127.0.0.1", self.server.port, "mehmet")
        outsider = _connect("127.0.0.1", self.server.port, "yabanci")
        try:
            c1.sendall(encode_frame({"type": MessageType.CREATE_GROUP, "group_name": "Proje"}))
            group_id = read_frame(c1)[0]["group_id"]

            for m in ("ayse", "mehmet"):
                c1.sendall(encode_frame({"type": MessageType.ADD_MEMBER, "group_id": group_id, "member_id": m}))
                _ = read_frame(c1)
            _ = read_frame(c2)  # ayse eklendi bildirimi
            _ = read_frame(c2)  # mehmet eklendi bildirimi
            _ = read_frame(c3)  # mehmet eklendi bildirimi

            # Üye olmayan kullanıcı gruba yazamaz
            outsider.sendall(
                encode_frame({"type": MessageType.GROUP_TEXT, "group_id": group_id}, b"selam")
            )
            err_h, _ = read_frame(outsider)
            self.assertEqual(err_h["code"], "NOT_GROUP_MEMBER")

            # Grup metin mesajı
            msg = "Herkese merhaba!"
            c1.sendall(
                encode_frame(
                    {"type": MessageType.GROUP_TEXT, "group_id": group_id, "msg_id": "gt-1"},
                    msg.encode("utf-8"),
                )
            )
            ack_h, _ = read_frame(c1)
            self.assertEqual(ack_h["type"], MessageType.ACK)
            self.assertEqual(sorted(ack_h["relayed_to"]), ["ayse", "mehmet"])

            for rx in (c2, c3):
                h, p = read_frame(rx)
                self.assertEqual(h["type"], MessageType.GROUP_TEXT)
                self.assertEqual(h["sender"], "ali")
                self.assertEqual(h["group_id"], group_id)
                self.assertEqual(p.decode("utf-8"), msg)

            # Grup PDF aktarımı (parçalı)
            sha = hashlib.sha256(SAMPLE_PDF).hexdigest()
            c2.sendall(
                encode_frame(
                    {
                        "type": MessageType.GROUP_FILE_START,
                        "group_id": group_id,
                        "msg_id": "gpdf-1",
                        "filename": "grup_notlari.pdf",
                        "total_size": len(SAMPLE_PDF),
                    }
                )
            )
            for idx, off in enumerate(range(0, len(SAMPLE_PDF), 32768)):
                c2.sendall(
                    encode_frame(
                        {
                            "type": MessageType.GROUP_FILE_CHUNK,
                            "group_id": group_id,
                            "msg_id": "gpdf-1",
                            "filename": "grup_notlari.pdf",
                            "chunk_index": idx,
                        },
                        SAMPLE_PDF[off : off + 32768],
                    )
                )
            c2.sendall(
                encode_frame(
                    {
                        "type": MessageType.GROUP_FILE_END,
                        "group_id": group_id,
                        "msg_id": "gpdf-1",
                        "filename": "grup_notlari.pdf",
                        "total_size": len(SAMPLE_PDF),
                        "sha256": sha,
                    }
                )
            )

            ack_pdf, _ = read_frame(c2)
            self.assertEqual(ack_pdf["action"], MessageType.GROUP_FILE_END)
            self.assertEqual(sorted(ack_pdf["relayed_to"]), ["ali", "mehmet"])
            self.assertEqual(Path(ack_pdf["saved_path"]).read_bytes(), SAMPLE_PDF)

            for rx in (c1, c3):
                sh, _ = read_frame(rx)
                self.assertEqual(sh["type"], MessageType.GROUP_FILE_START)
                buf = bytearray()
                while True:
                    h, p = read_frame(rx)
                    if h["type"] == MessageType.GROUP_FILE_CHUNK:
                        buf.extend(p)
                    elif h["type"] == MessageType.GROUP_FILE_END:
                        break
                    else:
                        self.fail(f"Beklenmeyen tip: {h['type']}")
                self.assertEqual(bytes(buf), SAMPLE_PDF)
        finally:
            c1.close()
            c2.close()
            c3.close()
            outsider.close()

    def test_existing_client_handler_still_compatible(self) -> None:
        handler = MessageHandler()
        out = handler.handle({"type": MessageType.TEXT, "sender": "ali"}, "selam".encode("utf-8"))
        self.assertIn("ali: selam", out)


if __name__ == "__main__":
    unittest.main()
