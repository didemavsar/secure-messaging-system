import hashlib
import os
from pathlib import Path

from cryptography.hazmat.primitives import serialization as pem
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from crypto.signatures import public_hex


def _load(path, secret):
    try:
        key = pem.load_pem_private_key(path.read_bytes(), secret)
        if isinstance(key, Ed25519PrivateKey):
            return key
    except (TypeError, ValueError):
        pass
    raise ValueError("Kullanıcı adı veya şifre hatalı")


def client_key(sock, username, password):
    identity = sock.getpeercert(binary_form=True) + username.strip().casefold().encode()
    folder = Path.home() / ".halka" / "keys" / hashlib.sha256(identity).hexdigest()
    path = folder / "signing.pem"
    secret = password.encode()
    if path.exists():
        return _load(path, secret), None

    # Sunucu kaydı tamamlayıp yanıt ulaşmadan bağlantı kesilmiş olabilir.
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    for pending in folder.glob("*.pending"):
        try:
            key = _load(pending, secret)
            break
        except ValueError:
            continue
    else:
        key = Ed25519PrivateKey.generate()
        pending = folder / (public_hex(key) + ".pending")
        encrypted = key.private_bytes(pem.Encoding.PEM, pem.PrivateFormat.PKCS8,
                                      pem.BestAvailableEncryption(secret))
        with os.fdopen(os.open(pending, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
            f.write(encrypted)

    def confirm():
        pending.rename(path)

    return key, confirm
