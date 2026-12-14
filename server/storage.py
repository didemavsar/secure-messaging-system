from dataclasses import dataclass, field
from datetime import datetime, timezone
import hashlib
from pathlib import Path
import re
import threading
from typing import BinaryIO


_UNSAFE_FILENAME_RE = re.compile(r"[^A-Za-z0-9._-]")


def sanitize_filename(filename: str) -> str:
    base = Path(filename).name.strip()
    cleaned = _UNSAFE_FILENAME_RE.sub("_", base)
    if not cleaned or cleaned in {".", ".."}:
        return "received_document.pdf"
    return cleaned


@dataclass
class ActiveTransfer:
    transfer_id: str
    sender: str
    target: str | None
    filename: str
    saved_as: str
    dest_path: Path
    handle: BinaryIO
    expected_size: int | None = None
    bytes_written: int = 0
    hasher: "hashlib._Hash" = field(default_factory=hashlib.sha256)


class FileStorageManager:
    def __init__(self, received_dir: Path) -> None:
        self.received_dir = received_dir
        self.received_dir.mkdir(parents=True, exist_ok=True)
        self._transfers: dict[str, ActiveTransfer] = {}
        self._lock = threading.Lock()

    def _build_dest_path(self, sender: str, filename: str) -> tuple[str, Path]:
        safe_sender = sanitize_filename(sender)
        safe_name = sanitize_filename(filename)
        stamp = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S_%f")
        saved_as = f"{stamp}_{safe_sender}_{safe_name}"
        return saved_as, self.received_dir / saved_as

    def start_transfer(
        self,
        transfer_id: str,
        sender: str,
        target: str | None,
        filename: str,
        expected_size: int | None = None,
    ) -> ActiveTransfer:
        saved_as, dest_path = self._build_dest_path(sender, filename)
        with self._lock:
            if transfer_id in self._transfers:
                raise ValueError(f"Aktarım zaten açık: {transfer_id}")
            handle = open(dest_path, "wb")
            transfer = ActiveTransfer(
                transfer_id=transfer_id,
                sender=sender,
                target=target,
                filename=sanitize_filename(filename),
                saved_as=saved_as,
                dest_path=dest_path,
                handle=handle,
                expected_size=expected_size,
            )
            self._transfers[transfer_id] = transfer
            return transfer

    def write_chunk(self, transfer_id: str, data: bytes) -> int:
        with self._lock:
            transfer = self._transfers.get(transfer_id)
            if transfer is None:
                raise KeyError(f"Aktif dosya aktarımı bulunamadı: {transfer_id}")
            transfer.handle.write(data)
            transfer.bytes_written += len(data)
            transfer.hasher.update(data)
            return transfer.bytes_written

    def finish_transfer(
        self,
        transfer_id: str,
        expected_size: int | None = None,
        expected_sha256: str | None = None,
    ) -> dict[str, object]:
        with self._lock:
            transfer = self._transfers.pop(transfer_id, None)
            if transfer is None:
                raise KeyError(f"Aktif dosya aktarımı bulunamadı: {transfer_id}")

        try:
            transfer.handle.flush()
            transfer.handle.close()

            target_size = expected_size if expected_size is not None else transfer.expected_size
            if target_size is not None and transfer.bytes_written != target_size:
                raise ValueError(
                    f"Dosya boyutu uyuşmuyor: beklenen={target_size}, alınan={transfer.bytes_written}"
                )

            actual_sha256 = transfer.hasher.hexdigest()
            if expected_sha256 and actual_sha256.lower() != expected_sha256.lower():
                raise ValueError(
                    f"SHA-256 uyuşmuyor: beklenen={expected_sha256}, hesaplanan={actual_sha256}"
                )

            return {
                "filename": transfer.filename,
                "saved_as": transfer.saved_as,
                "saved_path": str(transfer.dest_path),
                "bytes_received": transfer.bytes_written,
                "sha256": actual_sha256,
            }
        except Exception:
            transfer.dest_path.unlink(missing_ok=True)
            raise

    def save_single_pdf(self, sender: str, filename: str, data: bytes) -> dict[str, object]:
        saved_as, dest_path = self._build_dest_path(sender, filename)
        dest_path.write_bytes(data)
        digest = hashlib.sha256(data).hexdigest()
        return {
            "filename": sanitize_filename(filename),
            "saved_as": saved_as,
            "saved_path": str(dest_path),
            "bytes_received": len(data),
            "sha256": digest,
        }

    def abort_transfer(self, transfer_id: str) -> None:
        with self._lock:
            transfer = self._transfers.pop(transfer_id, None)
        if transfer is None:
            return
        try:
            transfer.handle.close()
        finally:
            transfer.dest_path.unlink(missing_ok=True)

    def abort_sender_transfers(self, sender: str) -> None:
        with self._lock:
            keys = [k for k, v in self._transfers.items() if v.sender == sender]
        for key in keys:
            self.abort_transfer(key)
