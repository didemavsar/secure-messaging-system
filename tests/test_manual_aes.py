import os
import unittest

from crypto.manual_aes import aes128_gcm_encrypt, aes128_gcm_decrypt, encrypt_block, expand_key
from server.security import SecurityError, SessionKey, encrypt_frame_payload, decrypt_frame_payload


class ManualAesTests(unittest.TestCase):
    def test_nist_fips197_vector(self) -> None:
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        expected = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
        self.assertEqual(encrypt_block(pt, expand_key(key)), expected)

    def test_nist_gcm(self):
        """NIST GCM örnekleri, boş, tam ve AAD içeren kısmi bloklar."""
        for pt, ct, tag in [
            (b"", "", "58e2fccefa7e3061367f1d57a4e7455a"),
            (bytes(16), "0388dace60b6a392f328c2b971b2fe78", "ab6e47d42cec13bdf53a67b21257bddf"),
        ]:
            pair = bytes.fromhex(ct), bytes.fromhex(tag)
            self.assertEqual(aes128_gcm_encrypt(bytes(16), bytes(12), pt), pair)
            self.assertEqual(aes128_gcm_decrypt(bytes(16), bytes(12), *pair), pt)
        key = bytes.fromhex("feffe9928665731c6d6a8f9467308308")
        nonce = bytes.fromhex("cafebabefacedbaddecaf888")
        aad = bytes.fromhex("feedfacedeadbeeffeedfacedeadbeefabaddad2")
        data = bytes.fromhex("d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a72"
                             "1c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39")
        ct = bytes.fromhex("42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e"
                           "21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091")
        tag = bytes.fromhex("5bc94fbc3221a5db94fae95ae7121a47")
        self.assertEqual(aes128_gcm_encrypt(key, nonce, data, aad), (ct, tag))
        self.assertEqual(aes128_gcm_decrypt(key, nonce, ct, tag, aad), data)
        # NIST AES_GCM.pdf, GCM-AES128 örnek 1 ve 2 (AAD boş).
        for pt, expected, mac in [
            (b"", b"", "3247184b3c4f69a44dbcd22887bbb418"),
            (data + bytes.fromhex("1aafd255"), ct + bytes.fromhex("473f5985"),
             "4d5c2af327cd64a62cf35abd2ba6fab4"),
        ]:
            pair = expected, bytes.fromhex(mac)
            self.assertEqual(aes128_gcm_encrypt(key, nonce, pt), pair)
            self.assertEqual(aes128_gcm_decrypt(key, nonce, *pair), pt)

    def test_tampering(self):
        """Her girdinin tek bitlik değişimini manuel GCM reddetmeli."""
        key, nonce, aad = os.urandom(16), os.urandom(12), b"baslik"
        msg = "Şifreli Türkçe mesaj!".encode()
        ct, tag = aes128_gcm_encrypt(key, nonce, msg, aad)
        self.assertEqual(aes128_gcm_decrypt(key, nonce, ct, tag, aad), msg)
        for i in range(5):
            args = [key, nonce, ct, tag, aad]
            args[i] = bytes([args[i][0] ^ 1]) + args[i][1:]
            with self.assertRaises(ValueError):
                aes128_gcm_decrypt(*args)

    def test_nonce_directions(self):
        """Aynı anahtarda paralel gönderimler iki yönde de benzersiz olmalı."""
        from concurrent.futures import ThreadPoolExecutor
        from base64 import b64decode
        key = os.urandom(16)

        def send(i):
            # Aynı başlık ve gövde tekrar gönderilse de nonce değişir.
            h, _ = encrypt_frame_payload(key, {"type": "TEXT"}, from_server=bool(i % 2))
            nonce = b64decode(h["nonce"])
            self.assertEqual(len(nonce), 12)
            self.assertEqual(nonce[0] >> 7, i % 2)
            return nonce

        with ThreadPoolExecutor(8) as pool:
            self.assertEqual(len(set(pool.map(send, range(128)))), 128)

    def test_frame_binding(self):
        """Yön, dosya kimliği, hedef ve sıra değişiklikleri kabul edilmez."""
        key = os.urandom(16)
        h = dict(type="FILE_CHUNK", msg_id="a", chunk_index=0, target="Ada")
        packet, ct = encrypt_frame_payload(key, h, b"pdf")
        with self.assertRaises(SecurityError):
            decrypt_frame_payload(key, packet, ct)
        receiver = SessionKey(key)
        self.assertEqual(decrypt_frame_payload(receiver, packet, ct, from_server=False), b"pdf")
        with self.assertRaises(SecurityError):
            decrypt_frame_payload(receiver, packet, ct, from_server=False)
        for field, value in dict(msg_id="b", chunk_index=1, target="Ali", tag="").items():
            with self.assertRaises(SecurityError):
                decrypt_frame_payload(key, dict(packet, **{field: value}), ct, from_server=False)
