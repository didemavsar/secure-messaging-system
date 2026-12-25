import base64
from dataclasses import dataclass, field
import hashlib
import secrets
import json
import threading
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa
from kyber_py.ml_kem import ML_KEM_768

from server.protocol import KeyExchangeAlgorithm, utc_now_iso


_DH_2048_P_HEX = (
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF"
)
DH_2048_P = int(_DH_2048_P_HEX, 16)
DH_2048_G = 2


class SecurityError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def derive_aes128_key(shared_secret: bytes) -> bytes:
    return hashlib.sha256(shared_secret).digest()[:16]


def key_fingerprint(aes_key: bytes) -> str:
    return hashlib.sha256(aes_key).hexdigest()[:16]


# Oturum anahtarları her değişimde yenilenir. Tüm iş parçacıkları ve
# bağlantılar aynı sayacı paylaşır. En yüksek bit iki yönü ayırır.
_nonce_lock = threading.Lock()
_nonce_start = secrets.randbits(95)
_nonce_count = 0


class SessionKey(bytes):
    """Anahtar baytlarını değiştirmeden oturuma ait doğrulanmış nonce değerlerini izler."""

    def __init__(self, key):
        # Her uçta tek alıcı vardır. Eşzamanlı gönderiler sıra dışı gelebilir.
        self.received = set()


def _next_nonce(from_server):
    """Rastgele başlangıçtan itibaren 95 bitlik alanı tekrarsız dolaşır."""
    global _nonce_count
    with _nonce_lock:
        if _nonce_count >= 2**95:
            raise SecurityError("NONCE_LIMIT", "Nonce alanı tükendi.")
        value = (_nonce_start + _nonce_count) % 2**95
        _nonce_count += 1
    return (value | (int(from_server) << 95)).to_bytes(12, "big")


def _aad(header):
    """Etiket dışındaki tüm başlığı iki uçta aynı JSON baytlarına dönüştürür."""
    fields = {k: v for k, v in header.items() if k != "tag"}
    return json.dumps(fields, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def encrypt_frame_payload(key, header, plaintext=b"", *, from_server=False):
    """Boyut, zaman, yön, alıcı ve dosya bilgilerini şifreli gövdeye bağlar."""
    from crypto.manual_aes import aes128_gcm_encrypt
    nonce = _next_nonce(from_server)
    out = dict(header, mode="SECURE", size=len(plaintext), timestamp=utc_now_iso(),
               nonce=base64.b64encode(nonce).decode("ascii"))
    ciphertext, tag = aes128_gcm_encrypt(key, nonce, plaintext, _aad(out))
    out["tag"] = base64.b64encode(tag).decode("ascii")
    return out, ciphertext


def decrypt_frame_payload(key, header, ciphertext, *, from_server=True):
    """Yön ve etiketi denetler, doğrulanmamış gövdeyi uygulamaya iletmez."""
    from crypto.manual_aes import aes128_gcm_decrypt
    try:
        nonce = base64.b64decode(header["nonce"], validate=True)
        tag = base64.b64decode(header["tag"], validate=True)
        if (len(nonce) != 12 or nonce[0] >> 7 != from_server
                or header["mode"] != "SECURE" or header["size"] != len(ciphertext)):
            raise ValueError
        plaintext = aes128_gcm_decrypt(key, nonce, ciphertext, tag, _aad(header))
        if isinstance(key, SessionKey):
            if nonce in key.received:
                raise ValueError
            key.received.add(nonce)
        return plaintext
    except (ValueError, KeyError, TypeError) as exc:
        raise SecurityError("AUTH_FAILED", "GCM paketi doğrulanamadı.") from exc


@dataclass
class PendingKeyExchange:
    algorithm: str
    private_state: Any
    challenge_fields: dict[str, Any]
    keygen_ms: float
    started_at: float = field(default_factory=time.perf_counter)
    challenge_bytes: int = 0


def start_server_key_exchange(algorithm: str) -> PendingKeyExchange:
    if algorithm not in KeyExchangeAlgorithm.ALL:
        raise SecurityError(
            "UNSUPPORTED_KEX",
            f"Desteklenmeyen anahtar dağıtım yöntemi: {algorithm}",
        )

    t0 = time.perf_counter()
    if algorithm == KeyExchangeAlgorithm.RSA_2048:
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        keygen_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return PendingKeyExchange(
            algorithm=algorithm,
            private_state=priv,
            challenge_fields={"algorithm": algorithm, "public_key_pem": pub_pem},
            keygen_ms=keygen_ms,
        )

    if algorithm == KeyExchangeAlgorithm.DH_2048:
        priv_x = secrets.randbelow(DH_2048_P - 3) + 2
        pub_y = pow(DH_2048_G, priv_x, DH_2048_P)
        keygen_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return PendingKeyExchange(
            algorithm=algorithm,
            private_state=priv_x,
            challenge_fields={
                "algorithm": algorithm,
                "p": _DH_2048_P_HEX,
                "g": DH_2048_G,
                "server_public_y": format(pub_y, "x"),
            },
            keygen_ms=keygen_ms,
        )

    if algorithm == KeyExchangeAlgorithm.ECDH:
        priv = ec.generate_private_key(ec.SECP256R1())
        pub_pem = priv.public_key().public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo,
        ).decode("ascii")
        keygen_ms = round((time.perf_counter() - t0) * 1000.0, 3)
        return PendingKeyExchange(
            algorithm=algorithm,
            private_state=priv,
            challenge_fields={
                "algorithm": algorithm,
                "curve": "SECP256R1",
                "server_public_pem": pub_pem,
            },
            keygen_ms=keygen_ms,
        )

    ek, dk = ML_KEM_768.keygen()
    keygen_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    return PendingKeyExchange(
        algorithm=algorithm,
        private_state=dk,
        challenge_fields={
            "algorithm": algorithm,
            "ek": base64.b64encode(ek).decode("ascii"),
        },
        keygen_ms=keygen_ms,
    )


def finish_server_key_exchange(
    pending: PendingKeyExchange,
    header: dict[str, Any],
    finish_frame_bytes: int,
) -> tuple[bytes, dict[str, Any]]:
    algo = pending.algorithm
    try:
        if algo == KeyExchangeAlgorithm.RSA_2048:
            enc_b64 = header.get("encrypted_key")
            if not isinstance(enc_b64, str):
                raise SecurityError("INVALID_KEX_PAYLOAD", "encrypted_key alanı gerekli.")
            encrypted = base64.b64decode(enc_b64.encode("ascii"))
            aes_key = pending.private_state.decrypt(
                encrypted,
                asym_padding.OAEP(
                    mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None,
                ),
            )
            if len(aes_key) != 16:
                raise SecurityError("INVALID_AES_KEY", "Çözülen AES anahtarı 16 byte olmalıdır.")

        elif algo == KeyExchangeAlgorithm.DH_2048:
            y_hex = header.get("client_public_y")
            if not isinstance(y_hex, str):
                raise SecurityError("INVALID_KEX_PAYLOAD", "client_public_y alanı gerekli.")
            peer_y = int(y_hex, 16)
            if not (2 <= peer_y <= DH_2048_P - 2):
                raise SecurityError("INVALID_KEX_PAYLOAD", "Geçersiz DH açık değeri.")
            shared_int = pow(peer_y, pending.private_state, DH_2048_P)
            shared = shared_int.to_bytes(256, "big")
            aes_key = derive_aes128_key(shared)

        elif algo == KeyExchangeAlgorithm.ECDH:
            peer_pem = header.get("client_public_pem")
            if not isinstance(peer_pem, str):
                raise SecurityError("INVALID_KEX_PAYLOAD", "client_public_pem alanı gerekli.")
            peer_pub = serialization.load_pem_public_key(peer_pem.encode("ascii"))
            if not isinstance(peer_pub, ec.EllipticCurvePublicKey):
                raise SecurityError("INVALID_KEX_PAYLOAD", "Geçersiz ECDH açık anahtarı.")
            shared = pending.private_state.exchange(ec.ECDH(), peer_pub)
            aes_key = derive_aes128_key(shared)

        else:
            ct_b64 = header.get("ciphertext")
            if not isinstance(ct_b64, str):
                raise SecurityError("INVALID_KEX_PAYLOAD", "ciphertext alanı gerekli.")
            ct = base64.b64decode(ct_b64.encode("ascii"))
            shared = ML_KEM_768.decaps(pending.private_state, ct)
            aes_key = derive_aes128_key(shared)
    except SecurityError:
        raise
    except Exception as exc:
        raise SecurityError("KEX_FAILED", f"Anahtar değişimi tamamlanamadı: {exc}") from exc

    exchange_ms = round((time.perf_counter() - pending.started_at) * 1000.0, 3)
    metrics = {
        "algorithm": algo,
        "keygen_ms": pending.keygen_ms,
        "exchange_ms": exchange_ms,
        "packet_bytes": pending.challenge_bytes + finish_frame_bytes,
        "key_fingerprint": key_fingerprint(aes_key),
    }
    return SessionKey(aes_key), metrics
