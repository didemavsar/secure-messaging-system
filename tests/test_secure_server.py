import base64
import hashlib
import os
from pathlib import Path
import secrets
import socket
import tempfile
import unittest
from tests.auth_helpers import setup_tls, logged_in, signed
from crypto.signatures import public_hex, verify

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding
from kyber_py.ml_kem import ML_KEM_768

from server.config import ServerConfig
from server.protocol import KeyExchangeAlgorithm, MessageType, encode_frame, read_frame
from server.relay_server import RelayServer
from server.security import decrypt_frame_payload, encrypt_frame_payload, derive_aes128_key


SAMPLE_PDF = b"%PDF-1.4\n1 0 obj<< /Type /Catalog >>endobj\n%%EOF\n" * 600


def _client_key_exchange(sock: socket.socket, algorithm: str) -> tuple[bytes, dict]:
    sock.sendall(
        encode_frame(
            {"type": MessageType.KEY_EXCHANGE_INIT, "algorithm": algorithm, "msg_id": f"kex-{algorithm}"}
        )
    )
    ch_h, _ = read_frame(sock)
    assert ch_h["type"] == MessageType.KEY_EXCHANGE_CHALLENGE

    if algorithm == KeyExchangeAlgorithm.RSA_2048:
        pub = serialization.load_pem_public_key(ch_h["public_key_pem"].encode("ascii"))
        aes_key = os.urandom(16)
        enc_key = pub.encrypt(
            aes_key,
            asym_padding.OAEP(
                mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )
        finish_fields = {"encrypted_key": base64.b64encode(enc_key).decode("ascii")}
    elif algorithm == KeyExchangeAlgorithm.DH_2048:
        p = int(ch_h["p"], 16)
        g = int(ch_h["g"])
        priv_x = secrets.randbelow(p - 3) + 2
        pub_y = pow(g, priv_x, p)
        server_y = int(ch_h["server_public_y"], 16)
        shared = pow(server_y, priv_x, p).to_bytes(256, "big")
        aes_key = derive_aes128_key(shared)
        finish_fields = {"client_public_y": format(pub_y, "x")}
    elif algorithm == KeyExchangeAlgorithm.ECDH:
        priv = ec.generate_private_key(ec.SECP256R1())
        server_pub = serialization.load_pem_public_key(ch_h["server_public_pem"].encode("ascii"))
        aes_key = derive_aes128_key(priv.exchange(ec.ECDH(), server_pub))
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        finish_fields = {"client_public_pem": pub_pem}
    else:
        ek = base64.b64decode(ch_h["ek"].encode("ascii"))
        shared, ct = ML_KEM_768.encaps(ek)
        aes_key = derive_aes128_key(shared)
        finish_fields = {"ciphertext": base64.b64encode(ct).decode("ascii")}

    sock.sendall(
        encode_frame(
            {"type": MessageType.KEY_EXCHANGE_FINISH, "msg_id": f"kex-{algorithm}", **finish_fields}
        )
    )
    ack_h, _ = read_frame(sock)
    assert ack_h["type"] == MessageType.ACK
    assert ack_h["action"] == "KEY_EXCHANGE"
    return aes_key, ack_h


def _secure_frame(sender, key, header, data=b""):
    """Gerçek istemciyle aynı doğrulanmış çerçeveyi üretir."""
    return encode_frame(*encrypt_frame_payload(key, signed(sender, header, data), data))


def _connect_secure(host: str, port: int, client_id: str, algorithm: str) -> tuple[socket.socket, bytes, dict]:
    sock = logged_in(port, client_id)
    aes_key, kex_metrics = _client_key_exchange(sock, algorithm)
    return sock, aes_key, kex_metrics


class SecureRelayServerTests(unittest.TestCase):
    def setUp(self) -> None:
        setup_tls(self)
        self._tmp_dir = tempfile.TemporaryDirectory()
        self.received_dir = Path(self._tmp_dir.name)
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            mode="secure",
            received_dir=self.received_dir, users_file=self.received_dir / "users.json",
        )
        self.server = RelayServer(config)
        self.server.start()

    def tearDown(self) -> None:
        self.server.stop()
        self._tmp_dir.cleanup()

    def test_kex_metrics_are_per_connection(self):
        with logged_in(self.server.port, "Ada") as a, logged_in(self.server.port, "Ece") as b:
            ada = self.server._get_session("Ada")
            ece = self.server._get_session("Ece")
            with self.assertLogs("secure_messaging_server", level="INFO") as logs:
                _, first = _client_key_exchange(a, KeyExchangeAlgorithm.ECDH)
                self.assertIsNone(ece.kex_metrics)
                _, second = _client_key_exchange(b, KeyExchangeAlgorithm.RSA_2048)
            for session, ack, line in zip((ada, ece), (first, second), logs.output, strict=True):
                for field in ("algorithm", "keygen_ms", "exchange_ms", "packet_bytes"):
                    self.assertEqual(session.kex_metrics[field], ack[field])
                self.assertIn(f"kullanıcı={session.client_id}", line)
                self.assertIn(f"değişim={ack['exchange_ms']:.3f} ms", line)
                self.assertNotIn(ack["key_fingerprint"], line)

    def test_bad_signatures_are_not_stored_or_relayed(self):
        a, key, _ = _connect_secure("127.0.0.1", self.server.port, "Ada", KeyExchangeAlgorithm.ECDH)
        self.addCleanup(a.close)
        b, dest, _ = _connect_secure("127.0.0.1", self.server.port, "Ece", KeyExchangeAlgorithm.ECDH)
        self.addCleanup(b.close)
        h = dict(type="TEXT", target="Ece", msg_id="1")
        forged = signed(b, h, b"bad")
        forged["signing_key"] = public_hex(b.signer)
        for bad in (h, signed(a, h, b"original"), forged):
            a.sendall(encode_frame(*encrypt_frame_payload(key, bad, b"bad")))
            self.assertEqual(read_frame(a)[0]["code"], "INVALID_SIGNATURE")
        self.assertEqual(self.server.messages.fetch_history("Ece"), [])
        good = signed(a, h, b"ok")
        a.sendall(encode_frame(*encrypt_frame_payload(key, good, b"ok")))
        received, body = read_frame(b)
        self.assertEqual(received["signature"], good["signature"])
        self.assertEqual(received["signing_key"], public_hex(a.signer))
        verify(received, decrypt_frame_payload(dest, received, body))

    def test_all_four_key_exchange_methods_and_metrics(self) -> None:
        for idx, algo in enumerate(
            [
                KeyExchangeAlgorithm.RSA_2048,
                KeyExchangeAlgorithm.DH_2048,
                KeyExchangeAlgorithm.ECDH,
                KeyExchangeAlgorithm.ML_KEM_768,
            ],
            1,
        ):
            sock, aes_key, metrics = _connect_secure("127.0.0.1", self.server.port, f"user{idx}", algo)
            try:
                self.assertEqual(len(aes_key), 16)
                self.assertEqual(metrics["algorithm"], algo)
                self.assertGreaterEqual(metrics["keygen_ms"], 0.0)
                self.assertGreaterEqual(metrics["exchange_ms"], 0.0)
                self.assertGreater(metrics["packet_bytes"], 0)
            finally:
                sock.close()

    def test_reject_invalid_pdf(self):
        """Etiket, sıra veya son özet hatasında sunucu aktarımı silmeli."""
        sender, key, _ = _connect_secure("127.0.0.1", self.server.port, "ada", KeyExchangeAlgorithm.ECDH)
        self.addCleanup(sender.close)
        dest, _, _ = _connect_secure("127.0.0.1", self.server.port, "ece", KeyExchangeAlgorithm.ECDH)
        self.addCleanup(dest.close)
        for fault in ("tag", "index", "digest"):
            fields = dict(msg_id=fault, target="ece", filename="test.pdf")
            start = dict(fields, type=MessageType.FILE_START, total_size=3)
            sender.sendall(_secure_frame(sender, key, start))
            chunk = dict(fields, type=MessageType.FILE_CHUNK, chunk_index=int(fault == "index"))
            h, ct = encrypt_frame_payload(key, signed(sender, chunk, b"pdf"), b"pdf")
            if fault == "tag":
                tag = base64.b64decode(h["tag"])
                h["tag"] = base64.b64encode(bytes([tag[0] ^ 1]) + tag[1:]).decode()
            sender.sendall(encode_frame(h, ct))
            if fault == "digest":
                sender.sendall(_secure_frame(sender, key, dict(start, type=MessageType.FILE_END, sha256="0"*64)))
            error, _ = read_frame(sender)
            self.assertEqual(error["type"], MessageType.ERROR)
            self.assertEqual(error["msg_id"], fault)
            self.assertFalse(list(self.received_dir.glob("*.pdf*")))

    def test_secure_text_and_pdf_reencryption_between_different_kex(self) -> None:
        c1, k1, _ = _connect_secure("127.0.0.1", self.server.port, "client1", KeyExchangeAlgorithm.RSA_2048)
        c2, k2, _ = _connect_secure("127.0.0.1", self.server.port, "client2", KeyExchangeAlgorithm.ML_KEM_768)
        self.assertNotEqual(k1, k2)
        try:
            secret_msg = "Bu gizli metin Wiresharkta okunmamali!"

            wire_frame = _secure_frame(c1, k1,
                {
                    "type": MessageType.TEXT,
                    "mode": "SECURE",
                    "target": "client2",
                    "sender": "sahte",
                    "msg_id": "sec-txt-1",
                },
                secret_msg.encode("utf-8"),
            )
            self.assertNotIn(secret_msg.encode("utf-8"), wire_frame)
            c1.sendall(wire_frame)

            rx_h, rx_p = read_frame(c2)
            self.assertEqual(rx_h["mode"], "SECURE")
            self.assertEqual(rx_h["sender"], "client1")
            self.assertNotIn(secret_msg.encode("utf-8"), rx_p)
            decrypted = decrypt_frame_payload(k2, rx_h, rx_p).decode("utf-8")
            self.assertEqual(decrypted, secret_msg)

            ack_h, _ = read_frame(c1)
            self.assertEqual(ack_h["type"], MessageType.ACK)
            self.assertEqual(ack_h["relayed_to"], ["client2"])

            # Şifreli tek-çerçeve PDF gönderimi ve sunucu diskinde açık PDF olarak kaydı

            pdf_wire = _secure_frame(c1, k1,
                {
                    "type": MessageType.PDF,
                    "mode": "SECURE",
                    "target": "client2",
                    "filename": "gizli_rapor.pdf",
                    "msg_id": "sec-pdf-1",
                },
                SAMPLE_PDF,
            )
            self.assertNotIn(b"%PDF-1.4", pdf_wire)
            c1.sendall(pdf_wire)

            rx_pdf_h, rx_pdf_p = read_frame(c2)
            self.assertNotIn(b"%PDF-1.4", rx_pdf_p)
            plain_pdf = decrypt_frame_payload(k2, rx_pdf_h, rx_pdf_p)
            verify(rx_pdf_h, plain_pdf)
            self.assertEqual(plain_pdf, SAMPLE_PDF)

            ack_pdf, _ = read_frame(c1)
            self.assertEqual(Path(ack_pdf["saved_path"]).read_bytes(), SAMPLE_PDF)
        finally:
            c1.close()
            c2.close()

    def test_secure_group_text_and_chunked_pdf_reencrypts_per_member(self) -> None:
        c1, k1, _ = _connect_secure("127.0.0.1", self.server.port, "ali", KeyExchangeAlgorithm.ECDH)
        c2, k2, _ = _connect_secure("127.0.0.1", self.server.port, "ayse", KeyExchangeAlgorithm.DH_2048)
        c3, k3, _ = _connect_secure("127.0.0.1", self.server.port, "mehmet", KeyExchangeAlgorithm.ML_KEM_768)
        try:
            c1.sendall(encode_frame({"type": MessageType.CREATE_GROUP, "group_name": "GuvenliGrup"}))
            gid = read_frame(c1)[0]["group_id"]
            for m in ("ayse", "mehmet"):
                c1.sendall(encode_frame({"type": MessageType.ADD_MEMBER, "group_id": gid, "member_id": m}))
                _ = read_frame(c1)
            _ = read_frame(c2)
            _ = read_frame(c2)
            _ = read_frame(c3)

            msg = "Şifreli grup mesajı!"

            c1.sendall(
                _secure_frame(c1, k1,
                    {
                        "type": MessageType.GROUP_TEXT,
                        "group_id": gid,
                        "msg_id": "sgt-1",
                    },
                    msg.encode("utf-8"),
                )
            )
            ack, _ = read_frame(c1)
            self.assertEqual(sorted(ack["relayed_to"]), ["ayse", "mehmet"])

            for sock, key in ((c2, k2), (c3, k3)):
                h, p = read_frame(sock)
                self.assertEqual(h["type"], MessageType.GROUP_TEXT)
                self.assertEqual(h["mode"], "SECURE")
                plain = decrypt_frame_payload(key, h, p).decode("utf-8")
                verify(h, plain.encode())
                self.assertEqual(plain, msg)

            # Parçalı şifreli grup PDF
            sha = hashlib.sha256(SAMPLE_PDF).hexdigest()
            c2.sendall(
                _secure_frame(c2, k2,
                    {
                        "type": MessageType.GROUP_FILE_START,
                        "group_id": gid,
                        "msg_id": "sgpdf-1",
                        "filename": "sifreli_grup.pdf",
                        "total_size": len(SAMPLE_PDF),
                    }
                )
            )
            for idx, off in enumerate(range(0, len(SAMPLE_PDF), 8192)):
                chunk_plain = SAMPLE_PDF[off : off + 8192]

                c2.sendall(
                    _secure_frame(c2, k2,
                        {
                            "type": MessageType.GROUP_FILE_CHUNK,
                            "group_id": gid,
                            "msg_id": "sgpdf-1",
                            "filename": "sifreli_grup.pdf",
                            "chunk_index": idx,
                        },
                        chunk_plain,
                    )
                )
            c2.sendall(
                _secure_frame(c2, k2,
                    {
                        "type": MessageType.GROUP_FILE_END,
                        "group_id": gid,
                        "msg_id": "sgpdf-1",
                        "filename": "sifreli_grup.pdf",
                        "total_size": len(SAMPLE_PDF),
                        "sha256": sha,
                    }
                )
            )

            ack_end, _ = read_frame(c2)
            self.assertEqual(ack_end["action"], MessageType.GROUP_FILE_END)
            self.assertEqual(Path(ack_end["saved_path"]).read_bytes(), SAMPLE_PDF)

            for sock, key in ((c1, k1), (c3, k3)):
                sh, _ = read_frame(sock)
                self.assertEqual(sh["type"], MessageType.GROUP_FILE_START)
                self.assertEqual(decrypt_frame_payload(key, sh, b""), b"")
                verify(sh, b"")
                assembled = bytearray()
                while True:
                    h, p = read_frame(sock)
                    if h["type"] == MessageType.GROUP_FILE_CHUNK:
                        self.assertNotIn(b"%PDF-1.4", p)
                        chunk = decrypt_frame_payload(key, h, p)
                        verify(h, chunk)
                        with self.assertRaises(ValueError):
                            verify(dict(h, chunk_index=-1), chunk)
                        assembled.extend(chunk)
                    elif h["type"] == MessageType.GROUP_FILE_END:
                        self.assertEqual(decrypt_frame_payload(key, h, p), b"")
                        verify(h, b"")
                        break
                    else:
                        self.fail(f"Beklenmeyen tip: {h['type']}")
                self.assertEqual(bytes(assembled), SAMPLE_PDF)
        finally:
            c1.close()
            c2.close()
            c3.close()

    def test_rejects_text_before_key_exchange(self) -> None:
        sock = logged_in(self.server.port, "ham")
        try:
            sock.sendall(encode_frame({"type": MessageType.TEXT, "target": "yok"}, b"acik"))
            err_h, _ = read_frame(sock)
            self.assertEqual(err_h["type"], MessageType.ERROR)
            self.assertEqual(err_h["code"], "KEY_EXCHANGE_REQUIRED")
        finally:
            sock.close()


if __name__ == "__main__":
    unittest.main()
