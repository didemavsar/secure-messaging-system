"""Kullanıcı kayıt (üye olma) deposu; parolaları Salt + Pepper + PBKDF2-SHA256 ve AES-128 ile saklar."""

import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import threading
from typing import Any

from server.security import aes128_encrypt, aes128_decrypt, SecurityError


RESERVED_USERNAMES = frozenset({"auto", "other"})
PBKDF2_ITERATIONS = 200_000
HASH_ALGORITHM = "PBKDF2-HMAC-SHA256+AES-128-CBC"


class UserRegistrationError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _apply_pepper(password: str, pepper: bytes) -> bytes:
    """Sunucuya özgü pepper varsa parolayı PBKDF2 öncesinde HMAC-SHA256 ile karıştırır."""
    raw = password.encode("utf-8")
    if not pepper:
        return raw
    return hmac.new(pepper, raw, hashlib.sha256).digest()


def _hash_password(password: str, salt: bytes, pepper: bytes = b"") -> bytes:
    material = _apply_pepper(password, pepper)
    return hashlib.pbkdf2_hmac("sha256", material, salt, PBKDF2_ITERATIONS)


def _restrict_permissions(path: Path) -> None:
    if os.name != "nt":
        os.chmod(path, 0o600)


class UserRegistry:
    """Kullanıcı adı ve şifre ile yeni üye kaydını thread-safe ve şifreli özetle yönetir."""

    def __init__(
        self,
        storage_path: Path | None = None,
        pepper: str | bytes | None = None,
        db_key: bytes | None = None,
    ) -> None:
        self.storage_path = storage_path
        env_pepper = os.environ.get("SMS_PASSWORD_PEPPER", "")
        raw_pepper = env_pepper if pepper is None else pepper
        self._pepper = raw_pepper.encode("utf-8") if isinstance(raw_pepper, str) else bytes(raw_pepper)
        self._db_key = db_key or self._load_or_create_db_key()
        if len(self._db_key) != 16:
            raise ValueError("Veritabanı mühürleme anahtarı 16 byte olmalıdır.")
        self._lock = threading.Lock()
        self._users: dict[str, dict[str, Any]] = {}
        if self.storage_path is not None:
            self._load()

    def _load_or_create_db_key(self) -> bytes:
        env_key_hex = os.environ.get("SMS_USERS_DB_KEY", "").strip()
        if env_key_hex:
            return bytes.fromhex(env_key_hex)
        if self.storage_path is None:
            return os.urandom(16)

        key_path = self.storage_path.with_name(f".{self.storage_path.stem}.key")
        if key_path.is_file():
            return bytes.fromhex(key_path.read_text(encoding="ascii").strip())

        if self.storage_path.is_file() and self.storage_path.read_text(encoding="utf-8").strip() not in ("", "{}"):
            raise ValueError("Kullanıcı anahtarı eksik. Özgün .users.key veya SMS_USERS_DB_KEY gerekli.")
        key = os.urandom(16)
        key_path.parent.mkdir(parents=True, exist_ok=True)
        key_path.write_text(key.hex(), encoding="ascii")
        _restrict_permissions(key_path)
        return key

    def _load(self) -> None:
        assert self.storage_path is not None
        if not self.storage_path.is_file():
            return
        try:
            raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise ValueError("Kullanıcı deposu okunamadı.") from exc
        if not isinstance(raw, dict) or not all(isinstance(v, dict) for v in raw.values()):
            raise ValueError("Geçersiz kullanıcı deposu.")
        self._users = raw

    def _save(self) -> None:
        if self.storage_path is None:
            return
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.storage_path.with_suffix(".tmp")
        tmp_path.write_text(
            json.dumps(self._users, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
        _restrict_permissions(tmp_path)
        tmp_path.replace(self.storage_path)

    @staticmethod
    def validate_username(username: Any) -> str:
        if not isinstance(username, str):
            raise UserRegistrationError("INVALID_USERNAME", "Kullanıcı adı metin olmalıdır.")
        clean = username.strip()
        if len(clean) < 3 or len(clean) > 32:
            raise UserRegistrationError(
                "INVALID_USERNAME",
                "Kullanıcı adı 3 ile 32 karakter arasında olmalıdır.",
            )
        if any(ch.isspace() for ch in clean):
            raise UserRegistrationError("INVALID_USERNAME", "Kullanıcı adında boşluk bulunamaz.")
        if clean.casefold() in RESERVED_USERNAMES:
            raise UserRegistrationError(
                "INVALID_USERNAME",
                f"'{clean}' ayrılmış bir kullanıcı adıdır.",
            )
        return clean

    @staticmethod
    def validate_password(password: Any) -> str:
        if not isinstance(password, str) or len(password) < 4 or not password.strip():
            raise UserRegistrationError(
                "INVALID_PASSWORD",
                "Şifre en az 4 karakter olmalıdır.",
            )
        return password

    def is_registered(self, username: str) -> bool:
        clean = username.strip().casefold()
        with self._lock:
            return clean in self._users

    def list_usernames(self) -> list[str]:
        with self._lock:
            return sorted(record["username"] for record in self._users.values())

    def register_user(self, username: Any, password: Any) -> dict[str, str]:
        clean_user = self.validate_username(username)
        valid_pass = self.validate_password(password)
        key = clean_user.casefold()

        salt = os.urandom(16)
        digest = _hash_password(valid_pass, salt, self._pepper)
        iv, sealed_digest = aes128_encrypt(self._db_key, digest)
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")

        with self._lock:
            if key in self._users:
                raise UserRegistrationError(
                    "USERNAME_TAKEN",
                    f"Bu kullanıcı adı zaten kayıtlı: {clean_user}",
                )
            self._users[key] = {
                "username": clean_user,
                "salt": salt.hex(),
                "iv": base64.b64encode(iv).decode("ascii"),
                "sealed_hash": base64.b64encode(sealed_digest).decode("ascii"),
                "hash_algorithm": HASH_ALGORITHM,
                "iterations": PBKDF2_ITERATIONS,
                "peppered": bool(self._pepper),
                "created_at": created_at,
            }
            try:
                self._save()
            except OSError:
                del self._users[key]
                raise

        return {"username": clean_user, "created_at": created_at}

    def authenticate(self, username, password):
        """Başarıda kayıttaki özgün kullanıcı adını döndür."""
        if not isinstance(username, str) or not isinstance(password, str) or not password.strip():
            return None
        with self._lock:
            record = self._users.get(username.strip().casefold())
        try:
            salt = bytes.fromhex(record["salt"]) if record else bytes(16)
            digest = _hash_password(password, salt, self._pepper if record and record["peppered"] else b"")
            if record and record["iterations"] == PBKDF2_ITERATIONS:
                expected = aes128_decrypt(self._db_key, base64.b64decode(record["iv"]),
                                          base64.b64decode(record["sealed_hash"]))
                if hmac.compare_digest(expected, digest):
                    return record["username"]
        except (SecurityError, KeyError, ValueError, TypeError):
            return None
        return None
