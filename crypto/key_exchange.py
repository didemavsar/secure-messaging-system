"""İstemci tarafı anahtar dağıtımı (ECDH, DH-2048, RSA-2048, ML-KEM-768) ve AES-128 yardımcıları."""

import base64
import os
import secrets
from typing import Any, Callable

from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding as asym_padding, rsa
from kyber_py.ml_kem import ML_KEM_768

from server.protocol import KeyExchangeAlgorithm
from server.security import SecurityError, aes128_decrypt, aes128_encrypt, derive_aes128_key

SUPPORTED_KEX_ALGORITHMS = (
    KeyExchangeAlgorithm.ECDH,
    KeyExchangeAlgorithm.DH_2048,
    KeyExchangeAlgorithm.RSA_2048,
    KeyExchangeAlgorithm.ML_KEM_768,
)


def _kex_dh_2048(challenge: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    """Diffie-Hellman (2048-bit) ile istemci açık değerini üretir ve ortak AES-128 anahtarını türetir."""
    p_hex = challenge.get("p")
    g = challenge.get("g")
    server_y_hex = challenge.get("server_public_y")
    if not isinstance(p_hex, str) or not isinstance(g, int) or not isinstance(server_y_hex, str):
        raise SecurityError("INVALID_KEX_CHALLENGE", "DH-2048 challenge alanları eksik.")

    p = int(p_hex, 16)
    server_y = int(server_y_hex, 16)
    if p <= 3 or not (2 <= server_y <= p - 2):
        raise SecurityError("INVALID_KEX_CHALLENGE", "Geçersiz DH-2048 sunucu açık değeri.")

    priv_x = secrets.randbelow(p - 3) + 2
    pub_y = pow(g, priv_x, p)
    shared_bytes = pow(server_y, priv_x, p).to_bytes((p.bit_length() + 7) // 8, "big")
    aes_key = derive_aes128_key(shared_bytes)
    return aes_key, {"client_public_y": format(pub_y, "x")}


def _kex_ecdh(challenge: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    """ECC (ECDH SECP256R1) ile geçici anahtar çifti üretir ve ortak AES-128 anahtarını türetir."""
    server_pem = challenge.get("server_public_pem")
    if not isinstance(server_pem, str):
        raise SecurityError("INVALID_KEX_CHALLENGE", "ECDH server_public_pem alanı eksik.")

    server_pub = serialization.load_pem_public_key(server_pem.encode("ascii"))
    if not isinstance(server_pub, ec.EllipticCurvePublicKey):
        raise SecurityError("INVALID_KEX_CHALLENGE", "Geçersiz ECDH sunucu açık anahtarı.")

    priv = ec.generate_private_key(ec.SECP256R1())
    shared_secret = priv.exchange(ec.ECDH(), server_pub)
    aes_key = derive_aes128_key(shared_secret)
    pub_pem = priv.public_key().public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    ).decode("ascii")
    return aes_key, {"client_public_pem": pub_pem}


def _kex_rsa_2048(challenge: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    """RSA-2048 OAEP ile rastgele üretilen AES-128 anahtarını sunucu açık anahtarıyla şifreler."""
    pub_pem = challenge.get("public_key_pem")
    if not isinstance(pub_pem, str):
        raise SecurityError("INVALID_KEX_CHALLENGE", "RSA public_key_pem alanı eksik.")

    pub = serialization.load_pem_public_key(pub_pem.encode("ascii"))
    if not isinstance(pub, rsa.RSAPublicKey):
        raise SecurityError("INVALID_KEX_CHALLENGE", "Geçersiz RSA açık anahtarı.")

    aes_key = os.urandom(16)
    encrypted_key = pub.encrypt(
        aes_key,
        asym_padding.OAEP(
            mgf=asym_padding.MGF1(algorithm=hashes.SHA256()),
            algorithm=hashes.SHA256(),
            label=None,
        ),
    )
    return aes_key, {"encrypted_key": base64.b64encode(encrypted_key).decode("ascii")}


def _kex_ml_kem_768(challenge: dict[str, Any]) -> tuple[bytes, dict[str, Any]]:
    """Kyber (ML-KEM-768) ile gizli değeri kapsüller ve AES-128 anahtarını türetir."""
    ek_b64 = challenge.get("ek")
    if not isinstance(ek_b64, str):
        raise SecurityError("INVALID_KEX_CHALLENGE", "ML-KEM-768 ek alanı eksik.")

    ek = base64.b64decode(ek_b64.encode("ascii"))
    shared_secret, ciphertext = ML_KEM_768.encaps(ek)
    aes_key = derive_aes128_key(shared_secret)
    return aes_key, {"ciphertext": base64.b64encode(ciphertext).decode("ascii")}


_KEX_HANDLERS: dict[str, Callable[[dict[str, Any]], tuple[bytes, dict[str, Any]]]] = {
    KeyExchangeAlgorithm.DH_2048: _kex_dh_2048,
    KeyExchangeAlgorithm.ECDH: _kex_ecdh,
    KeyExchangeAlgorithm.RSA_2048: _kex_rsa_2048,
    KeyExchangeAlgorithm.ML_KEM_768: _kex_ml_kem_768,
}


def process_key_exchange_challenge(
    challenge: dict[str, Any],
    algorithm: str | None = None,
) -> tuple[bytes, dict[str, Any]]:
    """Sunucudan gelen KEY_EXCHANGE_CHALLENGE paketini işler; (aes_key, finish_fields) döner."""
    algo = algorithm or str(challenge.get("algorithm") or "")
    handler = _KEX_HANDLERS.get(algo)
    if handler is None:
        raise SecurityError("UNSUPPORTED_KEX", f"Desteklenmeyen anahtar dağıtım yöntemi: {algo}")

    try:
        aes_key, finish_fields = handler(challenge)
    except SecurityError:
        raise
    except Exception as exc:
        raise SecurityError("KEX_CLIENT_FAILED", f"{algo} anahtar değişimi başarısız: {exc}") from exc

    if len(aes_key) != 16:
        raise SecurityError("INVALID_AES_KEY", "Üretilen AES-128 anahtarı 16 byte olmalıdır.")
    return aes_key, finish_fields


def encrypt_frame_payload(aes_key: bytes, plaintext: bytes) -> tuple[str, bytes]:
    """Veriyi AES-128-CBC (PKCS#7) ile şifreler; (base64_iv, ciphertext) döner."""
    iv, ciphertext = aes128_encrypt(aes_key, plaintext)
    return base64.b64encode(iv).decode("ascii"), ciphertext


def decrypt_frame_payload(aes_key: bytes, iv_b64: Any, ciphertext: bytes) -> bytes:
    """Base64 IV ve şifreli gövdeyi AES-128-CBC (PKCS#7) ile çözer."""
    if not isinstance(iv_b64, str) or not iv_b64:
        raise SecurityError("INVALID_IV", "Şifreli pakette 'iv' alanı zorunludur.")
    try:
        iv = base64.b64decode(iv_b64.encode("ascii"))
    except Exception as exc:
        raise SecurityError("INVALID_IV", f"IV base64 çözülemedi: {exc}") from exc
    return aes128_decrypt(aes_key, iv, ciphertext)
