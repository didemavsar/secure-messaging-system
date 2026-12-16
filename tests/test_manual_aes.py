import os
import unittest

from crypto.compare_aes import library_cbc_encrypt, library_cbc_decrypt
from crypto.manual_aes import encrypt_block, expand_key
from server.security import aes128_decrypt, aes128_encrypt


class ManualAesTests(unittest.TestCase):
    def test_nist_fips197_vector(self) -> None:
        key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        expected = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
        self.assertEqual(encrypt_block(pt, expand_key(key)), expected)

    def test_server_matches_library_cbc_pkcs7(self) -> None:
        key = os.urandom(16)
        for msg in (b"", b"A", b"0123456789ABCDEF", "Şifreli Türkçe Mesaj!".encode("utf-8")):
            iv, manual_ct = aes128_encrypt(key, msg)
            lib_ct = library_cbc_encrypt(key, iv, msg)
            self.assertEqual(manual_ct, lib_ct)
            self.assertEqual(library_cbc_decrypt(key, iv, manual_ct), msg)
            self.assertEqual(aes128_decrypt(key, iv, lib_ct), msg)


if __name__ == "__main__":
    unittest.main()
