import base64
from dataclasses import dataclass, field
import hashlib
# import os
import secrets
import time
from typing import Any

from cryptography.hazmat.primitives import hashes, serialization
# from cryptography.hazmat.primitives import padding as sym_padding
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa
# from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from kyber_py.ml_kem import ML_KEM_768

from server.protocol import KeyExchangeAlgorithm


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


def aes128_encrypt(aes_key: bytes, plaintext: bytes) -> tuple[bytes, bytes]:
    if len(aes_key) != 16:
        raise SecurityError("INVALID_AES_KEY", "AES-128 anahtarı 16 byte olmalıdır.")
    # crypto.__init__ de server.security yüklediğinden yerel import kullanılır.
    from crypto.manual_aes import aes128_cbc_encrypt

    # Eski kütüphane sürümü (karşılaştırma için crypto/compare_aes.py).
    # iv = os.urandom(16)
    # padder = sym_padding.PKCS7(128).padder()
    # padded = padder.update(plaintext) + padder.finalize()
    # cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
    # encryptor = cipher.encryptor()
    # ciphertext = encryptor.update(padded) + encryptor.finalize()
    # return iv, ciphertext
    return aes128_cbc_encrypt(aes_key, plaintext)


def aes128_decrypt(aes_key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
    if len(aes_key) != 16:
        raise SecurityError("INVALID_AES_KEY", "AES-128 anahtarı 16 byte olmalıdır.")
    if len(iv) != 16:
        raise SecurityError("INVALID_IV", "IV uzunluğu 16 byte olmalıdır.")
    from crypto.manual_aes import aes128_cbc_decrypt

    try:
        # cipher = Cipher(algorithms.AES(aes_key), modes.CBC(iv))
        # decryptor = cipher.decryptor()
        # padded = decryptor.update(ciphertext) + decryptor.finalize()
        # unpadder = sym_padding.PKCS7(128).unpadder()
        # return unpadder.update(padded) + unpadder.finalize()
        return aes128_cbc_decrypt(aes_key, iv, ciphertext)
    except ValueError as exc:
        raise SecurityError("DECRYPTION_FAILED", f"AES-128 çözme hatası: {exc}") from exc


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
    return aes_key, metrics
