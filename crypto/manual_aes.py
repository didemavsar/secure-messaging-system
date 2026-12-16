"""Kütüphanesiz (manuel) AES-128 uygulaması (FIPS 197)."""

import os


def _gf_mul(a: int, b: int) -> int:
    """GF(2^8) üzerinde 0x11B (x^8 + x^4 + x^3 + x + 1) modunda çarpma."""
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi_bit = a & 0x80
        a = (a << 1) & 0xFF
        if hi_bit:
            a ^= 0x1B
        b >>= 1
    return res


def _gf_inv(a: int) -> int:
    """GF(2^8) içinde çarpımsal ters (a^254); 0 için 0 döner."""
    if a == 0:
        return 0
    res = 1
    base = a
    exp = 254
    while exp > 0:
        if exp & 1:
            res = _gf_mul(res, base)
        base = _gf_mul(base, base)
        exp >>= 1
    return res


def _rotl8(x: int, shift: int) -> int:
    return ((x << shift) | (x >> (8 - shift))) & 0xFF


def _build_sboxes() -> tuple[list[int], list[int]]:
    sbox = [0] * 256
    inv_sbox = [0] * 256
    for i in range(256):
        b = _gf_inv(i)
        s = b ^ _rotl8(b, 1) ^ _rotl8(b, 2) ^ _rotl8(b, 3) ^ _rotl8(b, 4) ^ 0x63
        sbox[i] = s
        inv_sbox[s] = i
    return sbox, inv_sbox


def _build_rcon() -> list[int]:
    rcon = []
    val = 1
    for _ in range(10):
        rcon.append(val)
        val = _gf_mul(val, 2)
    return rcon


S_BOX, INV_S_BOX = _build_sboxes()
RCON = _build_rcon()


def _xor_bytes(a: bytes, b: bytes) -> bytes:
    return bytes(x ^ y for x, y in zip(a, b))


def _bytes_to_state(block: bytes) -> list[list[int]]:
    """16 byte bloğu 4x4 sütun öncelikli (column-major) durum matrisine çevirir."""
    return [[block[r + 4 * c] for c in range(4)] for r in range(4)]


def _state_to_bytes(state: list[list[int]]) -> bytes:
    return bytes(state[r][c] for c in range(4) for r in range(4))


def expand_key(key: bytes) -> list[bytes]:
    """16 byte AES-128 anahtarından 11 adet 16 byte'lık round key üretir."""
    if len(key) != 16:
        raise ValueError("AES-128 anahtarı tam olarak 16 byte olmalıdır.")

    words = [list(key[i : i + 4]) for i in range(0, 16, 4)]
    for i in range(4, 44):
        temp = list(words[i - 1])
        if i % 4 == 0:
            temp = [S_BOX[b] for b in (temp[1], temp[2], temp[3], temp[0])]
            temp[0] ^= RCON[i // 4 - 1]
        words.append([a ^ b for a, b in zip(words[i - 4], temp)])

    return [bytes(b for w in words[r * 4 : (r + 1) * 4] for b in w) for r in range(11)]


def _sub_bytes(state: list[list[int]], sbox: list[int]) -> None:
    for r in range(4):
        for c in range(4):
            state[r][c] = sbox[state[r][c]]


def _shift_rows(state: list[list[int]]) -> None:
    for r in range(1, 4):
        state[r] = state[r][r:] + state[r][:r]


def _inv_shift_rows(state: list[list[int]]) -> None:
    for r in range(1, 4):
        state[r] = state[r][-r:] + state[r][:-r]


# MixColumns sabit katsay?lar? i?in GF(2^8) ?arp?mlar?n? bir kez hesapla.
_M2, _M3, _M9, _M11, _M13, _M14 = (
    bytes(_gf_mul(k, x) for x in range(256)) for k in (2, 3, 9, 11, 13, 14)
)


def _mix_columns(state: list[list[int]]) -> None:
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        state[0][c] = _M2[s0] ^ _M3[s1] ^ s2 ^ s3
        state[1][c] = s0 ^ _M2[s1] ^ _M3[s2] ^ s3
        state[2][c] = s0 ^ s1 ^ _M2[s2] ^ _M3[s3]
        state[3][c] = _M3[s0] ^ s1 ^ s2 ^ _M2[s3]


def _inv_mix_columns(state: list[list[int]]) -> None:
    for c in range(4):
        s0, s1, s2, s3 = state[0][c], state[1][c], state[2][c], state[3][c]
        state[0][c] = _M14[s0] ^ _M11[s1] ^ _M13[s2] ^ _M9[s3]
        state[1][c] = _M9[s0] ^ _M14[s1] ^ _M11[s2] ^ _M13[s3]
        state[2][c] = _M13[s0] ^ _M9[s1] ^ _M14[s2] ^ _M11[s3]
        state[3][c] = _M11[s0] ^ _M13[s1] ^ _M9[s2] ^ _M14[s3]


def _add_round_key(state: list[list[int]], round_key: bytes) -> None:
    for c in range(4):
        for r in range(4):
            state[r][c] ^= round_key[r + 4 * c]


def encrypt_block(block: bytes, round_keys: list[bytes]) -> bytes:
    """Tek bir 16 byte bloğu AES-128 ile şifreler."""
    if len(block) != 16:
        raise ValueError("AES blok boyutu 16 byte olmalıdır.")

    state = _bytes_to_state(block)
    _add_round_key(state, round_keys[0])

    for rnd in range(1, 10):
        _sub_bytes(state, S_BOX)
        _shift_rows(state)
        _mix_columns(state)
        _add_round_key(state, round_keys[rnd])

    _sub_bytes(state, S_BOX)
    _shift_rows(state)
    _add_round_key(state, round_keys[10])
    return _state_to_bytes(state)


def decrypt_block(block: bytes, round_keys: list[bytes]) -> bytes:
    """Tek bir 16 byte AES-128 şifreli bloğu çözer."""
    if len(block) != 16:
        raise ValueError("AES blok boyutu 16 byte olmalıdır.")

    state = _bytes_to_state(block)
    _add_round_key(state, round_keys[10])

    for rnd in range(9, 0, -1):
        _inv_shift_rows(state)
        _sub_bytes(state, INV_S_BOX)
        _add_round_key(state, round_keys[rnd])
        _inv_mix_columns(state)

    _inv_shift_rows(state)
    _sub_bytes(state, INV_S_BOX)
    _add_round_key(state, round_keys[0])
    return _state_to_bytes(state)


def pkcs7_pad(data: bytes, block_size: int = 16) -> bytes:
    pad_len = block_size - (len(data) % block_size)
    return data + bytes([pad_len] * pad_len)


def pkcs7_unpad(data: bytes, block_size: int = 16) -> bytes:
    if not data or len(data) % block_size != 0:
        raise ValueError("Geçersiz PKCS#7 blok uzunluğu.")
    pad_len = data[-1]
    if pad_len < 1 or pad_len > block_size or data[-pad_len:] != bytes([pad_len] * pad_len):
        raise ValueError("Geçersiz PKCS#7 dolgu baytları.")
    return data[:-pad_len]


def aes128_ecb_encrypt(key: bytes, plaintext: bytes, use_padding: bool = True) -> bytes:
    round_keys = expand_key(key)
    data = pkcs7_pad(plaintext) if use_padding else plaintext
    if len(data) % 16 != 0:
        raise ValueError("Padding kapalıyken veri 16 byte'ın katı olmalıdır.")
    return b"".join(encrypt_block(data[i : i + 16], round_keys) for i in range(0, len(data), 16))


def aes128_ecb_decrypt(key: bytes, ciphertext: bytes, use_padding: bool = True) -> bytes:
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("Şifreli metin 16 byte'ın katı olmalıdır.")
    round_keys = expand_key(key)
    plain = b"".join(decrypt_block(ciphertext[i : i + 16], round_keys) for i in range(0, len(ciphertext), 16))
    return pkcs7_unpad(plain) if use_padding else plain


def aes128_cbc_encrypt(key: bytes, plaintext: bytes, iv: bytes | None = None) -> tuple[bytes, bytes]:
    if iv is None:
        iv = os.urandom(16)
    if len(iv) != 16:
        raise ValueError("IV uzunluğu 16 byte olmalıdır.")

    round_keys = expand_key(key)
    padded = pkcs7_pad(plaintext)
    prev = iv
    chunks: list[bytes] = []
    for i in range(0, len(padded), 16):
        xored = _xor_bytes(padded[i : i + 16], prev)
        enc = encrypt_block(xored, round_keys)
        chunks.append(enc)
        prev = enc
    return iv, b"".join(chunks)


def aes128_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(iv) != 16:
        raise ValueError("IV uzunluğu 16 byte olmalıdır.")
    if not ciphertext or len(ciphertext) % 16 != 0:
        raise ValueError("Şifreli metin boş olamaz ve 16 byte'ın katı olmalıdır.")

    round_keys = expand_key(key)
    prev = iv
    chunks: list[bytes] = []
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i : i + 16]
        dec = decrypt_block(block, round_keys)
        chunks.append(_xor_bytes(dec, prev))
        prev = block
    return pkcs7_unpad(b"".join(chunks))
