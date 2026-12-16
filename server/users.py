"""Kullanıcı kayıt (üye olma) deposu; parolaları PBKDF2-SHA256 ve tuz (salt) ile saklar."""

from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import threading
from typing import Any


RESERVED_USERNAMES = frozenset({"auto", "other"})
PBKDF2_ITERATIONS = 100_000


class UserRegistrationError(Exception):
    def __init__(self, code: str, detail: str) -> None:
        super().__init__(detail)
        self.code = code
        self.detail = detail


def _hash_password(password: str, salt: bytes) -> str:
    digest = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PBKDF2_ITERATIONS)
    return digest.hex()


class UserRegistry:
    """Kullanıcı adı ve şifre ile yeni üye kaydını thread-safe ve kalıcı olarak yönetir."""

    def __init__(self, storage_path: Path | None = None) -> None:
        self.storage_path = storage_path
        self._lock = threading.Lock()
        self._users: dict[str, dict[str, Any]] = {}
        if self.storage_path is not None:
            self._load()

    def _load(self) -> None:
        assert self.storage_path is not None
        if not self.storage_path.is_file():
            return
        try:
            raw = json.loads(self.storage_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return
        if isinstance(raw, dict):
            self._users = {
                str(k): dict(v)
                for k, v in raw.items()
                if isinstance(v, dict)
            }

    def _save(self) -> None:
        if self.storage_path is None:
            return
        self.storage_path.parent.mkdir(parents=True, exist_ok=True)
        tmp_path = self.storage_path.with_suffix(".tmp")
        tmp_path.write_text(
            json.dumps(self._users, ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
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
        password_hash = _hash_password(valid_pass, salt)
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
                "password_hash": password_hash,
                "iterations": PBKDF2_ITERATIONS,
                "created_at": created_at,
            }
            self._save()

        return {"username": clean_user, "created_at": created_at}
