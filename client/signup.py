"""İstemci tarafı üye olma (kayıt) modülü; yalnızca yeni kullanıcı kaydı oluşturur (giriş yapmaz)."""

import getpass
import json
import socket
from typing import Any
import uuid

from crypto.key_exchange import encrypt_frame_payload, process_key_exchange_challenge
from server.protocol import KeyExchangeAlgorithm, MessageType as M, ProtocolError, encode_frame, read_frame
from server.security import SecurityError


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
    mode: str = "insecure",
    kex_algorithm: str = KeyExchangeAlgorithm.ECDH,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Sunucuya yalnızca SIGN_UP paketi göndererek yeni kullanıcı kaydı oluşturur."""
    clean_user = username.strip()
    if not clean_user:
        raise SignUpError("INVALID_USERNAME", "Kullanıcı adı boş olamaz.")
    if len(password) < 4 or not password.strip():
        raise SignUpError("INVALID_PASSWORD", "Şifre en az 4 karakter olmalıdır.")

    credentials_bytes = json.dumps(
        {"username": clean_user, "password": password},
        ensure_ascii=False,
    ).encode("utf-8")

    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            msg_id = str(uuid.uuid4())
            if mode == "secure":
                kex_id = str(uuid.uuid4())
                sock.sendall(
                    encode_frame(
                        {"type": M.KEY_EXCHANGE_INIT, "algorithm": kex_algorithm, "msg_id": kex_id}
                    )
                )
                ch_h, _ = read_frame(sock)
                if ch_h.get("type") == M.ERROR:
                    raise SignUpError(ch_h.get("code", "KEX_ERROR"), ch_h.get("detail", "Anahtar değişimi reddedildi."))
                if ch_h.get("type") != M.KEY_EXCHANGE_CHALLENGE:
                    raise SignUpError("KEX_ERROR", "Sunucudan anahtar değişimi yanıtı alınamadı.")

                aes_key, finish_fields = process_key_exchange_challenge(ch_h, algorithm=kex_algorithm)
                sock.sendall(encode_frame({"type": M.KEY_EXCHANGE_FINISH, "msg_id": kex_id, **finish_fields}))
                kex_ack, _ = read_frame(sock)
                if kex_ack.get("type") == M.ERROR:
                    raise SignUpError(kex_ack.get("code", "KEX_ERROR"), kex_ack.get("detail", "Anahtar değişimi tamamlanamadı."))
                if kex_ack.get("type") != M.ACK or kex_ack.get("action") != "KEY_EXCHANGE":
                    raise SignUpError("KEX_ERROR", "Anahtar değişimi onaylanamadı.")

                iv_b64, ciphertext = encrypt_frame_payload(aes_key, credentials_bytes)
                sock.sendall(
                    encode_frame(
                        {"type": M.SIGN_UP, "msg_id": msg_id, "mode": "SECURE", "iv": iv_b64},
                        ciphertext,
                    )
                )
            else:
                sock.sendall(
                    encode_frame(
                        {"type": M.SIGN_UP, "msg_id": msg_id, "mode": "INSECURE"},
                        credentials_bytes,
                    )
                )

            resp, _ = read_frame(sock)
            if resp.get("type") == M.ERROR:
                raise SignUpError(
                    str(resp.get("code") or "SIGNUP_FAILED"),
                    str(resp.get("detail") or "Kayıt tamamlanamadı."),
                )
            if resp.get("type") != M.ACK or resp.get("action") != M.SIGN_UP or resp.get("status") != "OK":
                raise SignUpError("SIGNUP_FAILED", "Sunucudan geçerli kayıt onayı alınamadı.")

            return {
                "username": str(resp.get("username") or clean_user),
                "created_at": str(resp.get("created_at") or ""),
            }
    except SignUpError:
        raise
    except (OSError, EOFError, ProtocolError, SecurityError) as exc:
        raise SignUpError("CONNECTION_FAILED", f"Kayıt sırasında bağlantı hatası: {exc}") from exc


def main() -> int:
    print("=== ÜYE OL (KAYIT) ===")
    try:
        host = input("Sunucu IP [127.0.0.1]: ").strip() or "127.0.0.1"
        port_raw = input("Port [5555]: ").strip() or "5555"
        if not port_raw.isdecimal() or not (1 <= int(port_raw) <= 65535):
            print("[HATA] Geçerli bir port numarası girin.")
            return 1
        mode_raw = input("Mod (insecure / secure) [insecure]: ").strip().lower() or "insecure"
        if mode_raw not in ("insecure", "secure"):
            print("[HATA] Mod 'insecure' veya 'secure' olmalıdır.")
            return 1
        username = input("Kullanıcı adı: ").strip()
        password = getpass.getpass("Şifre (en az 4 karakter): ")
        confirm = getpass.getpass("Şifre tekrar: ")
        if password != confirm:
            print("[HATA] Şifreler eşleşmiyor.")
            return 1

        result = sign_up_user(host, int(port_raw), username, password, mode=mode_raw)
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
