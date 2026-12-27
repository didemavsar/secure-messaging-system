"""Ed25519 imzası, oturuma göre değişen AES/TLS alanlarından bağımsızdır."""
import json

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from server.protocol import MessageType as M

SIGNED = (M.TEXT, M.GROUP_TEXT, M.PDF, M.GROUP_PDF,
          M.FILE_START, M.FILE_CHUNK, M.FILE_END,
          M.GROUP_FILE_START, M.GROUP_FILE_CHUNK, M.GROUP_FILE_END)
FIELDS = ("type", "sender", "target", "group_id", "msg_id", "filename",
          "total_size", "chunk_index", "sha256", "halka_pdf")


def signed_bytes(header, payload):
    fields = {k: header[k] for k in FIELDS if k in header}
    return b"Halka-Ed25519-v1\0" + json.dumps(fields, separators=(",", ":")).encode() + b"\0" + payload


def public_hex(key):
    return key.public_key().public_bytes_raw().hex()


def pdf_summary(packet):
    return f"PDF · {packet['filename']} ({packet['total_size']} bayt)"


def sign(key, header, payload):
    header["signature"] = key.sign(signed_bytes(header, payload)).hex()


def verify(header, payload):
    """signing_key alanını yalnız doğrulanmış TLS sunucusu doldurur."""
    try:
        key = Ed25519PublicKey.from_public_bytes(bytes.fromhex(header["signing_key"]))
        key.verify(bytes.fromhex(header["signature"]), signed_bytes(header, payload))
    except (InvalidSignature, KeyError, TypeError, ValueError, RecursionError):
        raise ValueError("Ed25519 imzası geçersiz veya eksik.") from None


def verify_history(message, owner):
    sender, chat = message["sender"], message["chat"]
    if message["is_group"]:
        address = dict(type=M.GROUP_TEXT, group_id=chat)
    else:
        if sender != owner and sender != chat:
            raise ValueError("Sohbet kimliği uyuşmuyor.")
        address = dict(type=M.TEXT, target=chat if sender == owner else owner)
    verify(dict(address, sender=sender, msg_id=message["msg_id"],
                signing_key=message["signing_key"], signature=message["signature"]),
           message["body"].encode())
