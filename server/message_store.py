"""Sunucudaki merkezi SQLite mesaj deposu.

Her mesaj, konuşmadaki her kullanıcı (owner) için ayrı bir satır olarak tutulur.
Saklama kuralı her sohbet için ayrı uygulanır (kullanıcı + karşı taraf veya grup):
  * Henüz teslim edilmemiş (çevrim dışıyken gelen) mesajların hepsi saklanır.
  * Teslim edilmiş mesajlardan sohbet başına yalnızca en yeni ``limit``
    (varsayılan 10) tanesi saklanır, daha eskileri silinir. 10'dan az mesajı
    olan sohbetin hepsi kalır.
Kullanıcı bağlanıp geçmişi istediğinde: her sohbetin teslim edilmemiş mesajlarının
tamamı ve onlardan önceki son ``limit`` mesajı gönderilir. Ardından hepsi teslim
edildi sayılır ve her sohbette yeniden yalnız en yeni ``limit`` mesaj kalır.
"""
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import threading
from typing import Any


SCHEMA = """
CREATE TABLE IF NOT EXISTS users (
    name TEXT PRIMARY KEY
);
CREATE TABLE IF NOT EXISTS messages (
    id         INTEGER PRIMARY KEY AUTOINCREMENT,
    msg_key    INTEGER NOT NULL,
    owner      TEXT NOT NULL,
    chat       TEXT NOT NULL,
    is_group   INTEGER NOT NULL,
    sender     TEXT NOT NULL,
    body       TEXT NOT NULL,
    created_at TEXT NOT NULL,
    delivered  INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS messages_by_owner ON messages(owner, delivered, id);
CREATE TABLE IF NOT EXISTS counters (
    name  TEXT PRIMARY KEY,
    value INTEGER NOT NULL
);
"""


class MessageStore:
    def __init__(self, path: Path | str | None = None, limit: int = 10) -> None:
        if limit < 0:
            raise ValueError("limit negatif olamaz.")
        self.limit = limit
        target = ":memory:" if path is None else str(path)
        if path is not None:
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self._db = sqlite3.connect(target, check_same_thread=False)
        self._lock = threading.Lock()
        with self._lock, self._db:
            self._db.executescript(SCHEMA)
            columns = {row[1] for row in self._db.execute("PRAGMA table_info(messages)")}
            for column in ("msg_id", "signature"):
                if column not in columns:
                    self._db.execute(f"ALTER TABLE messages ADD COLUMN {column} TEXT")

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def add_user(self, name: str) -> None:
        with self._lock, self._db:
            self._db.execute("INSERT OR IGNORE INTO users(name) VALUES (?)", (name,))

    def is_known_user(self, name: str) -> bool:
        with self._lock:
            row = self._db.execute("SELECT 1 FROM users WHERE name=?", (name,)).fetchone()
        return row is not None

    def save(
        self,
        sender: str,
        body: str,
        copies: dict[str, tuple[str, bool]],
        is_group: bool = False,
        msg_id: str | None = None,
        signature: str | None = None,
    ) -> int:
        """Bir mesajı her alıcı için kaydeder ve ortak mesaj numarasını döndürür.

        ``copies``: owner -> (chat, delivered). Birebir sohbette chat karşı
        tarafın adı, grupta grup kimliğidir.
        """
        created_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
        with self._lock, self._db:
            self._db.execute(
                "INSERT INTO counters(name, value) VALUES ('msg_key', 1) "
                "ON CONFLICT(name) DO UPDATE SET value = value + 1"
            )
            msg_key = self._db.execute(
                "SELECT value FROM counters WHERE name='msg_key'"
            ).fetchone()[0]
            self._db.executemany(
                "INSERT INTO messages(msg_key, owner, chat, is_group, sender, body, created_at, delivered, msg_id, signature) "
                "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                [
                    (msg_key, owner, chat, int(is_group), sender, body, created_at, int(delivered), msg_id, signature)
                    for owner, (chat, delivered) in copies.items()
                ],
            )
            for owner in copies:
                self._prune(owner)
        return msg_key

    def fetch_history(self, owner: str) -> list[dict[str, Any]]:
        """Her sohbetin teslim edilmemişlerini ve onlardan önceki son ``limit`` mesajını döndürür."""
        with self._lock, self._db:
            unread = self._db.execute(
                "SELECT id, msg_key, chat, is_group, sender, body, created_at, delivered, msg_id, signature "
                "FROM messages WHERE owner=? AND delivered=0 ORDER BY id",
                (owner,),
            ).fetchall()
            earlier = self._db.execute(
                "SELECT id, msg_key, chat, is_group, sender, body, created_at, delivered, msg_id, signature FROM ("
                "  SELECT *, ROW_NUMBER() OVER (PARTITION BY chat, is_group ORDER BY id DESC) AS sira"
                "  FROM messages WHERE owner=? AND delivered=1"
                ") WHERE sira <= ?",
                (owner, self.limit),
            ).fetchall()
            rows = sorted(earlier + unread)
            self._db.execute(
                "UPDATE messages SET delivered=1 WHERE owner=? AND delivered=0", (owner,)
            )
            self._prune(owner)

        return [
            {
                "id": msg_key,
                "chat": chat,
                "is_group": bool(is_group),
                "sender": sender,
                "body": body,
                "created_at": created_at,
                "unread": not delivered,
                **({"msg_id": mid, "signature": signature} if signature else {}),
            }
            for _, msg_key, chat, is_group, sender, body, created_at, delivered, mid, signature in rows
        ]

    def count(self, owner: str, chat: str | None = None) -> tuple[int, int]:
        """(teslim edilmiş, teslim edilmemiş) satır sayısı; chat verilirse yalnız o sohbet."""
        query = (
            "SELECT COALESCE(SUM(delivered), 0), COALESCE(SUM(1 - delivered), 0) "
            "FROM messages WHERE owner=?"
        )
        params: tuple[str, ...] = (owner,)
        if chat is not None:
            query += " AND chat=?"
            params += (chat,)
        with self._lock:
            row = self._db.execute(query, params).fetchone()
        return int(row[0]), int(row[1])

    def _prune(self, owner: str) -> None:
        """Kullanıcının her sohbetinde teslim edilmiş en yeni ``limit`` mesaj dışındakileri siler."""
        # Kilit ve işlem çağıran tarafından tutulur.
        self._db.execute(
            "DELETE FROM messages WHERE id IN ("
            "  SELECT id FROM ("
            "    SELECT id, ROW_NUMBER() OVER (PARTITION BY chat, is_group ORDER BY id DESC) AS sira"
            "    FROM messages WHERE owner=? AND delivered=1"
            "  ) WHERE sira > ?"
            ")",
            (owner, self.limit),
        )
