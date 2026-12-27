"""İstemci tarafı üye olma (kayıt) modülü; yalnızca yeni kullanıcı kaydı oluşturur (giriş yapmaz)."""

import getpass
from server import tls
from client.signing import client_key
from crypto.signatures import public_hex
from typing import Any
import uuid

from server.protocol import KeyExchangeAlgorithm, MessageType as M, ProtocolError, encode_frame, read_frame


class SignUpError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def sign_up_user(
    host: str,
    port: int,
    username: str,
    password: str,
    *,
    mode: str = "secure",
    confirm: str,
    kex_algorithm: str = KeyExchangeAlgorithm.ECDH,
    timeout: float = 8.0,
) -> dict[str, Any]:
    if mode != "secure":
        raise SignUpError("DEMO_ONLY", "Demo modunda kayıt yapılamaz.")
    if not username.strip() or not password.strip():
        raise SignUpError("EMPTY", "Kullanıcı adı ve şifre gerekli.")
    if password != confirm:
        raise SignUpError("PASSWORD_MISMATCH", "Şifreler eşleşmiyor.")
    mid = uuid.uuid4().hex
    try:
        with tls.connect(host, port, timeout) as sock:
            key, save = client_key(sock, username, password)
            sock.sendall(encode_frame({"type": M.REGISTER, "msg_id": mid,
                                       "signing_key": public_hex(key),
                                       "username": username, "password": password, "confirm": confirm}))
            reply, _ = read_frame(sock)
    except ValueError as exc:
        raise SignUpError("KEY_ERROR", str(exc)) from exc
    except (OSError, EOFError, ProtocolError) as exc:
        raise SignUpError("CONNECTION_FAILED", "Güvenli bağlantı kurulamadı. Adresi ve sertifikayı kontrol edin.") from exc
    if reply.get("msg_id") != mid or reply["type"] != M.ACK or reply.get("action") != M.REGISTER:
        raise SignUpError(reply.get("code", "ERROR"), reply.get("detail", "Kayıt onaylanmadı."))
    if save:
        try:
            save()
        except OSError as exc:
            raise SignUpError("KEY_ERROR", "İmza anahtarı kaydedilemedi.") from exc
    return reply


def main() -> int:
    print("=== ÜYE OL (KAYIT) ===")
    try:
        host = input("Sunucu IP [127.0.0.1]: ").strip() or "127.0.0.1"
        port_raw = input("Port [5555]: ").strip() or "5555"
        if not port_raw.isdecimal() or not (1 <= int(port_raw) <= 65535):
            print("[HATA] Geçerli bir port numarası girin.")
            return 1
        username = input("Kullanıcı adı: ").strip()
        password = getpass.getpass("Şifre (en az 4 karakter): ")
        confirm = getpass.getpass("Şifre tekrar: ")
        if password != confirm:
            print("[HATA] Şifreler eşleşmiyor.")
            return 1

        result = sign_up_user(host, int(port_raw), username, password, confirm=confirm)
        print(f"[BAŞARILI] '{result['username']}' kullanıcısı kaydedildi.")
        return 0
    except SignUpError as exc:
        print(f"[HATA] {exc.detail}")
        return 1
    except (KeyboardInterrupt, EOFError):
        print("\nİptal edildi.")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
