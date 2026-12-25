"""Kütüphanesiz (manuel) AES-128 uygulaması (FIPS 197)."""

import hmac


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


# Eğitim amaçlıdır. Python AES ve alan işlemleri sabit zaman garantisi vermez.
def gf128_mul(x, y):
    """GF(2^128) çarpımında toplama XOR, indirgeme polinomu x^128+x^7+x^2+x+1."""
    result = 0
    for bit in range(127, -1, -1):
        if x & (1 << bit):
            result ^= y
        # GCM bit sıralamasında sağa kaydırma x ile çarpar.
        y = (y >> 1) ^ (0xe1000000000000000000000000000000 if y & 1 else 0)
    return result


def ghash(h, aad, ciphertext):
    """AAD ve şifreli metni ayrı ayrı sıfırla tamamlar, bit uzunluklarını bağlar."""
    acc = 0
    for data in (aad, ciphertext):
        for i in range(0, len(data), 16):
            block = data[i:i+16].ljust(16, bytes(1))
            acc = gf128_mul(acc ^ int.from_bytes(block, "big"), h)
    lengths = (len(aad) * 8 << 64) | (len(ciphertext) * 8)
    return gf128_mul(acc ^ lengths, h).to_bytes(16, "big")


def _ctr(keys, nonce, data):
    """J0'ın son 32 bitini artırıp şifreler. XOR son kısa blokta da dolgusuzdur."""
    out = bytearray()
    for counter, offset in enumerate(range(0, len(data), 16), 2):
        stream = encrypt_block(nonce + counter.to_bytes(4, "big"), keys)
        out.extend(_xor_bytes(data[offset:offset+16], stream))
    return bytes(out)


def _tag(keys, nonce, aad, ciphertext):
    """H = AES(0) ile bulunan GHASH değerini AES(J0) ile maskeler."""
    h = int.from_bytes(encrypt_block(bytes(16), keys), "big")
    mask = encrypt_block(nonce + (1).to_bytes(4, "big"), keys)
    return _xor_bytes(mask, ghash(h, aad, ciphertext))


def _keys(key, nonce, data, aad):
    """96 bit nonce ve GCM sayaç sınırlarını denetler."""
    if len(key) != 16 or len(nonce) != 12:
        raise ValueError("AES-128-GCM için 16 bayt anahtar ve 12 bayt nonce gerekir.")
    if len(data) > (2**32 - 2) * 16 or len(aad) >= 2**61:
        raise ValueError("GCM uzunluk sınırı aşıldı.")
    return expand_key(key)


def aes128_gcm_encrypt(key, nonce, plaintext, aad=b""):
    """Her anahtar için benzersiz nonce ile şifreli metin ve tam etiket üretir."""
    keys = _keys(key, nonce, plaintext, aad)
    ciphertext = _ctr(keys, nonce, plaintext)
    return ciphertext, _tag(keys, nonce, aad, ciphertext)


def aes128_gcm_decrypt(key, nonce, ciphertext, tag, aad=b""):
    """Etiketi sabit zamanda karşılaştırır, ancak doğrulanırsa CTR uygular."""
    keys = _keys(key, nonce, ciphertext, aad)
    if len(tag) != 16 or not hmac.compare_digest(_tag(keys, nonce, aad, ciphertext), tag):
        raise ValueError("GCM etiketi doğrulanamadı.")
    return _ctr(keys, nonce, ciphertext)


# Aynı işlemin kütüphaneyle gösterimi (çalıştırılmaz).
# from cryptography.hazmat.primitives.ciphers.aead import AESGCM
# aes = AESGCM(key)
# sealed = aes.encrypt(nonce, plaintext, aad)
# ciphertext, tag = sealed[:-16], sealed[-16:]
# plaintext = aes.decrypt(nonce, ciphertext + tag, aad)
