"""Salt, isteğe bağlı pepper ve PBKDF2-HMAC-SHA256 ile parola saklama."""

from datetime import datetime, timezone
import hashlib
import hmac
import json
import os
from pathlib import Path
import threading
from typing import Any

RESERVED_USERNAMES = frozenset({"auto", "other"})
PBKDF2_ITERATIONS = 200_000
HASH_ALGORITHM = "PBKDF2-HMAC-SHA256"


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
    def __init__(
        self,
        storage_path: Path | None = None,
        pepper: str | bytes | None = None,
    ) -> None:
        self.storage_path = storage_path
        env_pepper = os.environ.get("SMS_PASSWORD_PEPPER", "")
        raw_pepper = env_pepper if pepper is None else pepper
        self._pepper = raw_pepper.encode("utf-8") if isinstance(raw_pepper, str) else bytes(raw_pepper)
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

    def register_user(self, username: Any, password: Any, signing_key=None) -> dict[str, str]:
        clean_user = self.validate_username(username)
        valid_pass = self.validate_password(password)
        key = clean_user.casefold()

        salt = os.urandom(16)
        digest = _hash_password(valid_pass, salt, self._pepper)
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
                "password_hash": digest.hex(),
                "hash_algorithm": HASH_ALGORITHM,
                "iterations": PBKDF2_ITERATIONS,
                "peppered": bool(self._pepper),
                "created_at": created_at,
                **({"signing_key": signing_key} if signing_key else {}),
            }
            try:
                self._save()
            except OSError:
                del self._users[key]
                raise

        return {"username": clean_user, "created_at": created_at}

    def bind_signing_key(self, username, key):
        with self._lock:
            record = self._users[username.casefold()]
            if "signing_key" in record:
                if key != record["signing_key"]:
                    raise UserRegistrationError("KEY_MISMATCH", "Kayıtlı imza anahtarı uyuşmuyor.")
                return
            record["signing_key"] = key
            try:
                self._save()
            except OSError:
                del record["signing_key"]
                raise

    def signing_key(self, username):
        with self._lock:
            return self._users.get(username.casefold(), {}).get("signing_key")

    def authenticate(self, username, password):
        """Başarıda kayıttaki özgün kullanıcı adını döndür."""
        if not isinstance(username, str) or not isinstance(password, str) or not password.strip():
            return None
        with self._lock:
            record = self._users.get(username.strip().casefold())
        try:
            salt = bytes.fromhex(record["salt"]) if record else bytes(16)
            digest = _hash_password(password, salt, self._pepper if record and record["peppered"] else b"")
            if (record and record["hash_algorithm"] == HASH_ALGORITHM
                    and record["iterations"] == PBKDF2_ITERATIONS
                    and record["username"].casefold() == username.strip().casefold()):
                expected = bytes.fromhex(record["password_hash"])
                if hmac.compare_digest(expected, digest):
                    return record["username"]
        except (KeyError, ValueError, TypeError):
            return None
        return None
