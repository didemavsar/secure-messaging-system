from datetime import datetime, timezone
import json
import socket
import ssl
import threading
from typing import Any


class MessageType:
    LOGIN = "LOGIN"
    LOGOUT = "LOGOUT"
    SIGN_UP = "SIGN_UP"
    REGISTER = "REGISTER"
    LIST_CLIENTS = "LIST_CLIENTS"
    PING = "PING"
    HISTORY = "HISTORY"
    TEXT = "TEXT"
    FILE_START = "FILE_START"
    FILE_CHUNK = "FILE_CHUNK"
    FILE_END = "FILE_END"
    PDF = "PDF"
    ACK = "ACK"
    ERROR = "ERROR"

    CREATE_GROUP = "CREATE_GROUP"
    SET_ADMIN = "SET_ADMIN"
    ADD_MEMBER = "ADD_MEMBER"
    LIST_GROUPS = "LIST_GROUPS"
    GROUP_NOTIFY = "GROUP_NOTIFY"
    GROUP_TEXT = "GROUP_TEXT"
    GROUP_FILE_START = "GROUP_FILE_START"
    GROUP_FILE_CHUNK = "GROUP_FILE_CHUNK"
    GROUP_FILE_END = "GROUP_FILE_END"
    GROUP_PDF = "GROUP_PDF"

    KEY_EXCHANGE_INIT = "KEY_EXCHANGE_INIT"
    KEY_EXCHANGE_CHALLENGE = "KEY_EXCHANGE_CHALLENGE"
    KEY_EXCHANGE_FINISH = "KEY_EXCHANGE_FINISH"


class KeyExchangeAlgorithm:
    RSA_2048 = "RSA-2048"
    DH_2048 = "DH-2048"
    ECDH = "ECDH"
    ML_KEM_768 = "ML-KEM-768"

    ALL = {RSA_2048, DH_2048, ECDH, ML_KEM_768}


class ProtocolError(Exception):
    pass


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def encode_frame(header: dict[str, Any], payload: bytes = b"") -> bytes:
    frame_header = dict(header)
    frame_header["size"] = len(payload)
    frame_header.setdefault("timestamp", utc_now_iso())
    header_bytes = json.dumps(
        frame_header,
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return header_bytes + b"\n" + payload


def recv_exact(sock: socket.socket, num_bytes: int) -> bytes:
    if num_bytes == 0:
        return b""
    chunks: list[bytes] = []
    remaining = num_bytes
    while remaining > 0:
        chunk = sock.recv(remaining)
        if not chunk:
            raise EOFError("Bağlantı veri okunurken kapandı.")
        chunks.append(chunk)
        remaining -= len(chunk)
    return b"".join(chunks)


def recv_line(sock: socket.socket, max_bytes: int = 65536) -> bytes:
    buffer = bytearray()
    while True:
        if isinstance(sock, ssl.SSLSocket):
            # TLS soketlerinde MSG_PEEK desteklenmez.
            byte = sock.recv(1)
            if not byte:
                raise EOFError
            if byte == b"\n":
                return bytes(buffer)
            if len(buffer) >= max_bytes:
                raise ProtocolError("Başlık çok uzun.")
            buffer.extend(byte)
            continue
        peeked = sock.recv(4096, socket.MSG_PEEK)
        if not peeked:
            if not buffer:
                raise EOFError("Bağlantı kapatıldı.")
            raise ProtocolError("Başlık satırı tamamlanmadan bağlantı kesildi.")

        newline_idx = peeked.find(b"\n")
        if newline_idx != -1:
            consume_len = newline_idx + 1
            if len(buffer) + consume_len > max_bytes:
                raise ProtocolError("Başlık satırı maksimum boyutu aştı.")
            buffer.extend(recv_exact(sock, consume_len))
            return bytes(buffer[:-1])

        if len(buffer) + len(peeked) > max_bytes:
            raise ProtocolError("Başlık satırı maksimum boyutu aştı.")
        buffer.extend(recv_exact(sock, len(peeked)))


def read_frame(
    sock: socket.socket,
    max_header_bytes: int = 65536,
    max_payload_bytes: int = 100 * 1024 * 1024,
) -> tuple[dict[str, Any], bytes]:
    raw_line = recv_line(sock, max_bytes=max_header_bytes)
    try:
        header = json.loads(raw_line.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ProtocolError(f"Geçersiz JSON başlık: {exc}") from exc

    if not isinstance(header, dict):
        raise ProtocolError("Başlık bir JSON nesnesi olmalıdır.")

    msg_type = header.get("type")
    if not isinstance(msg_type, str) or not msg_type.strip():
        raise ProtocolError("Başlıkta geçerli bir 'type' alanı bulunmalıdır.")

    size = header.get("size", 0)
    if not isinstance(size, int) or isinstance(size, bool) or size < 0:
        raise ProtocolError("'size' alanı negatif olmayan bir tam sayı olmalıdır.")
    if size > max_payload_bytes:
        raise ProtocolError(f"Gövde boyutu ({size} byte) sınırı aşıyor.")

    payload = recv_exact(sock, size)
    return header, payload


def send_frame(
    sock: socket.socket,
    send_lock: threading.Lock,
    header: dict[str, Any],
    payload: bytes = b"",
) -> None:
    data = encode_frame(header, payload)
    with send_lock:
        sock.sendall(data)


def make_ack(
    action: str,
    msg_id: str | None = None,
    **extra: Any,
) -> dict[str, Any]:
    header: dict[str, Any] = {
        "type": MessageType.ACK,
        "action": action,
        "status": "OK",
    }
    if msg_id is not None:
        header["msg_id"] = msg_id
    header.update(extra)
    return header


def make_error(
    code: str,
    detail: str,
    msg_id: str | None = None,
) -> dict[str, Any]:
    header: dict[str, Any] = {
        "type": MessageType.ERROR,
        "code": code,
        "detail": detail,
        "status": "ERROR",
    }
    if msg_id is not None:
        header["msg_id"] = msg_id
    return header
