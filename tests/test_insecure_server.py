import hashlib
from pathlib import Path
import socket
import tempfile
import unittest

from server.config import ServerConfig
from server.protocol import MessageType, encode_frame, read_frame
from server.relay_server import InsecureRelayServer


SAMPLE_PDF_BYTES = (
    b"%PDF-1.4\n"
    b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n"
    b"2 0 obj\n<< /Type /Pages /Kids [] /Count 0 >>\nendobj\n"
    b"xref\n0 3\n0000000000 65535 f \n"
    b"trailer\n<< /Size 3 /Root 1 0 R >>\nstartxref\n9\n%%EOF\n"
) * 1500


def _connect_and_register(host: str, port: int, client_id: str) -> socket.socket:
    sock = socket.create_connection((host, port), timeout=5.0)
    sock.sendall(
        encode_frame({"type": MessageType.REGISTER, "client_id": client_id, "msg_id": f"reg-{client_id}"})
    )
    ack_header, ack_payload = read_frame(sock)
    assert ack_header["type"] == MessageType.ACK
    assert ack_header["client_id"] == client_id
    assert ack_payload == b""
    return sock


class InsecureRelayServerTests(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.received_dir = Path(self._tmp_dir.name)
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            mode="insecure",
            received_dir=self.received_dir,
        )
        self.server = InsecureRelayServer(config)
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        self._tmp_dir.cleanup()

    def test_text_relay_bidirectional_and_cleartext_framing(self) -> None:
        c1 = _connect_and_register("127.0.0.1", self.server.port, "client1")
        c2 = _connect_and_register("127.0.0.1", self.server.port, "client2")
        try:
            text_1 = "Merhaba client2, şifresiz test mesajı!"
            raw_frame = encode_frame(
                {
                    "type": MessageType.TEXT,
                    "mode": "INSECURE",
                    "target": "client2",
                    "msg_id": "m-1",
                },
                text_1.encode("utf-8"),
            )
            self.assertIn(text_1.encode("utf-8"), raw_frame)
            c1.sendall(raw_frame)

            relayed_header, relayed_payload = read_frame(c2)
            self.assertEqual(relayed_header["type"], MessageType.TEXT)
            self.assertEqual(relayed_header["mode"], "INSECURE")
            self.assertEqual(relayed_header["sender"], "client1")
            self.assertEqual(relayed_payload.decode("utf-8"), text_1)

            ack_header, _ = read_frame(c1)
            self.assertEqual(ack_header["type"], MessageType.ACK)
            self.assertEqual(ack_header["action"], MessageType.TEXT)
            self.assertEqual(ack_header["msg_id"], "m-1")
            self.assertEqual(ack_header["relayed_to"], ["client2"])

            text_2 = "Aleyküm selam client1!"
            c2.sendall(
                encode_frame(
                    {"type": MessageType.TEXT, "target": "auto", "msg_id": "m-2"},
                    text_2.encode("utf-8"),
                )
            )
            r2_header, r2_payload = read_frame(c1)
            self.assertEqual(r2_header["sender"], "client2")
            self.assertEqual(r2_payload.decode("utf-8"), text_2)

            ack2, _ = read_frame(c2)
            self.assertEqual(ack2["msg_id"], "m-2")
        finally:
            c1.close()
            c2.close()

    def test_chunked_pdf_relay_and_server_storage(self) -> None:
        c1 = _connect_and_register("127.0.0.1", self.server.port, "client1")
        c2 = _connect_and_register("127.0.0.1", self.server.port, "client2")
        try:
            chunk_size = 65536
            chunks = [
                SAMPLE_PDF_BYTES[i : i + chunk_size]
                for i in range(0, len(SAMPLE_PDF_BYTES), chunk_size)
            ]
            expected_sha = hashlib.sha256(SAMPLE_PDF_BYTES).hexdigest()

            c1.sendall(
                encode_frame(
                    {
                        "type": MessageType.FILE_START,
                        "target": "client2",
                        "msg_id": "pdf-1",
                        "filename": "../gizli_klasor/rapor_taslak.pdf",
                        "total_size": len(SAMPLE_PDF_BYTES),
                        "total_chunks": len(chunks),
                    }
                )
            )
            for idx, chunk in enumerate(chunks):
                chunk_frame = encode_frame(
                    {
                        "type": MessageType.FILE_CHUNK,
                        "target": "client2",
                        "msg_id": "pdf-1",
                        "filename": "rapor_taslak.pdf",
                        "chunk_index": idx,
                    },
                    chunk,
                )
                if idx == 0:
                    self.assertIn(b"%PDF-1.4", chunk_frame)
                c1.sendall(chunk_frame)

            c1.sendall(
                encode_frame(
                    {
                        "type": MessageType.FILE_END,
                        "target": "client2",
                        "msg_id": "pdf-1",
                        "filename": "rapor_taslak.pdf",
                        "total_size": len(SAMPLE_PDF_BYTES),
                        "sha256": expected_sha,
                    }
                )
            )

            start_h, _ = read_frame(c2)
            self.assertEqual(start_h["type"], MessageType.FILE_START)
            self.assertEqual(start_h["sender"], "client1")

            reassembled = bytearray()
            while True:
                h, p = read_frame(c2)
                if h["type"] == MessageType.FILE_CHUNK:
                    reassembled.extend(p)
                elif h["type"] == MessageType.FILE_END:
                    break
                else:
                    self.fail(f"Beklenmeyen çerçeve tipi: {h['type']}")

            self.assertEqual(bytes(reassembled), SAMPLE_PDF_BYTES)

            ack_h, _ = read_frame(c1)
            self.assertEqual(ack_h["type"], MessageType.ACK)
            self.assertEqual(ack_h["action"], MessageType.FILE_END)
            self.assertEqual(ack_h["bytes_received"], len(SAMPLE_PDF_BYTES))
            self.assertEqual(ack_h["sha256"], expected_sha)

            saved_path = Path(ack_h["saved_path"])
            self.assertTrue(saved_path.exists())
            self.assertEqual(saved_path.parent.resolve(), self.received_dir.resolve())
            self.assertEqual(saved_path.read_bytes(), SAMPLE_PDF_BYTES)
        finally:
            c1.close()
            c2.close()

    def test_single_shot_pdf_relay(self) -> None:
        c1 = _connect_and_register("127.0.0.1", self.server.port, "client1")
        c2 = _connect_and_register("127.0.0.1", self.server.port, "client2")
        try:
            mini_pdf = b"%PDF-1.4\n1 0 obj<<>>endobj\n%%EOF\n"
            c1.sendall(
                encode_frame(
                    {
                        "type": MessageType.PDF,
                        "target": "client2",
                        "msg_id": "mini-1",
                        "filename": "mini.pdf",
                    },
                    mini_pdf,
                )
            )
            relayed_h, relayed_p = read_frame(c2)
            self.assertEqual(relayed_h["type"], MessageType.PDF)
            self.assertEqual(relayed_p, mini_pdf)

            ack_h, _ = read_frame(c1)
            self.assertEqual(ack_h["type"], MessageType.ACK)
            self.assertEqual(ack_h["action"], MessageType.PDF)
            self.assertEqual(Path(ack_h["saved_path"]).read_bytes(), mini_pdf)
        finally:
            c1.close()
            c2.close()

    def test_missing_target_and_duplicate_register_return_error(self) -> None:
        c1 = _connect_and_register("127.0.0.1", self.server.port, "client1")
        c2_dup = socket.create_connection(("127.0.0.1", self.server.port), timeout=5.0)
        try:
            c1.sendall(
                encode_frame(
                    {"type": MessageType.TEXT, "target": "client2", "msg_id": "err-1"},
                    b"kimse yok",
                )
            )
            err_h, _ = read_frame(c1)
            self.assertEqual(err_h["type"], MessageType.ERROR)
            self.assertEqual(err_h["code"], "NO_TARGET_CLIENT")

            c2_dup.sendall(
                encode_frame({"type": MessageType.REGISTER, "client_id": "client1"})
            )
            dup_err_h, _ = read_frame(c2_dup)
            self.assertEqual(dup_err_h["type"], MessageType.ERROR)
            self.assertEqual(dup_err_h["code"], "REGISTER_FAILED")
        finally:
            c1.close()
            c2_dup.close()


if __name__ == "__main__":
    unittest.main()
