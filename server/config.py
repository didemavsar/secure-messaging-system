from dataclasses import dataclass
from pathlib import Path
import os


@dataclass(frozen=True)
class ServerConfig:
    host: str = os.environ.get("SMS_HOST", "0.0.0.0")
    port: int = int(os.environ.get("SMS_PORT", "5555"))
    mode: str = os.environ.get("SMS_MODE", "insecure")
    chunk_size: int = 65536
    max_header_bytes: int = 65536
    max_payload_bytes: int = 100 * 1024 * 1024
    received_dir: Path = Path(__file__).resolve().parent / "received_files"
    users_file: Path | None = None
    # None: veritabanı bellekte tutulur (testler için). server.main dosya yolu verir.
    db_path: Path | None = None
    history_limit: int = 10


DEFAULT_DB_PATH = Path(__file__).resolve().parent / "messages.sqlite3"
