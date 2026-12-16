"""Kütüphanesiz (manuel) AES-128 ile cryptography kütüphanesinin karşılaştırılması."""

import os
import time

from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

from crypto.manual_aes import (
    aes128_cbc_decrypt,
    aes128_cbc_encrypt,
    aes128_ecb_encrypt,
    encrypt_block,
    expand_key,
)


def library_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
    padder = sym_padding.PKCS7(128).padder()
    padded = padder.update(plaintext) + padder.finalize()
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    encryptor = cipher.encryptor()
    return encryptor.update(padded) + encryptor.finalize()


def library_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    cipher = Cipher(algorithms.AES(key), modes.CBC(iv))
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = sym_padding.PKCS7(128).unpadder()
    return unpadder.update(padded) + unpadder.finalize()


def run_comparison() -> None:
    print("=== 1. NIST FIPS 197 Ek-B Test Vektörü Kontrolü ===")
    nist_key = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
    nist_pt = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
    nist_expected = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
    nist_actual = encrypt_block(nist_pt, expand_key(nist_key))
    print(f"Beklenen : {nist_expected.hex()}")
    print(f"Manuel   : {nist_actual.hex()}")
    print(f"Eşleşme  : {nist_actual == nist_expected}\n")

    print("=== 2. Aynı Girdi (CBC + PKCS#7 + Aynı IV): Manuel vs Kütüphaneli ===")
    key = bytes.fromhex("00112233445566778899aabbccddeeff")
    iv = bytes.fromhex("0102030405060708090a0b0c0d0e0f10")
    plaintext = "KTÜ Güvenli Haberleşme Projesi - AES-128 Test Metni".encode("utf-8")

    t0 = time.perf_counter()
    _, manual_ct = aes128_cbc_encrypt(key, plaintext, iv=iv)
    manual_ms = (time.perf_counter() - t0) * 1000.0

    t1 = time.perf_counter()
    lib_ct = library_cbc_encrypt(key, iv, plaintext)
    lib_ms = (time.perf_counter() - t1) * 1000.0

    manual_dec = aes128_cbc_decrypt(key, iv, lib_ct)
    lib_dec = library_cbc_decrypt(key, iv, manual_ct)

    print(f"Plaintext uzunluğu : {len(plaintext)} byte")
    print(f"Ciphertext uzunluğu: {len(manual_ct)} byte (PKCS#7 ile 16'nın katı)")
    print(f"Manuel CBC (hex)   : {manual_ct.hex()}")
    print(f"Kütüphane CBC (hex): {lib_ct.hex()}")
    print(f"Birebir aynı mı?   : {manual_ct == lib_ct}")
    print(f"Çapraz çözme OK?   : {manual_dec == plaintext and lib_dec == plaintext}")
    print(f"Süre (Manuel/Lib)  : {manual_ms:.3f} ms / {lib_ms:.3f} ms\n")

    print("=== 3. Farkların Nedenleri (IV, Çalışma Modu, Padding) ===")
    iv2 = os.urandom(16)
    _, ct_iv2 = aes128_cbc_encrypt(key, plaintext, iv=iv2)
    print(f"[IV Farkı] Aynı metin, farklı IV -> çıktı farklı mı? {ct_iv2 != manual_ct}")

    repeated = b"KTU-YAZILIM-AES!" * 2
    ecb_ct = aes128_ecb_encrypt(key, repeated, use_padding=False)
    _, cbc_ct = aes128_cbc_encrypt(key, repeated, iv=iv)
    print(
        f"[Mod Farkı] ECB'de 2 özdeş blok aynı şifrelenir: "
        f"blok1==blok2 -> {ecb_ct[:16] == ecb_ct[16:32]}"
    )
    print(
        f"[Mod Farkı] CBC'de önceki blokla XOR nedeniyle farklıdır: "
        f"blok1==blok2 -> {cbc_ct[:16] == cbc_ct[16:32]}"
    )

    exact_16 = b"0123456789ABCDEF"
    ecb_nopad = aes128_ecb_encrypt(key, exact_16, use_padding=False)
    ecb_pad = aes128_ecb_encrypt(key, exact_16, use_padding=True)
    print(
        f"[Padding Farkı] 16 byte girdi -> padding=False: {len(ecb_nopad)} byte, "
        f"padding=True (PKCS#7): {len(ecb_pad)} byte (son 16 byte 0x10 dolgu bloğu)"
    )


if __name__ == "__main__":
    run_comparison()
