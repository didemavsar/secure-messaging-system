"""Güvensiz ve güvenli modda parçalı PDF aktarımı. Soketi yalnız Connection dinler."""

import hashlib
import os
import re
import shutil
import tempfile
import threading
import time
from pathlib import Path
from uuid import UUID, uuid4

from crypto.key_exchange import decrypt_frame_payload, encrypt_frame_payload
from server.protocol import MessageType as M
from server.security import SecurityError
from .direct import is_peer


CHUNK_SIZE = 64 * 1024
TIMEOUT = 60
DOWNLOADS = Path(__file__).resolve().parent / "downloads"


def validate_pdf(stream):
    """Uzantıya ek olarak PDF imzasını ve dosya sonu işaretini denetle."""
    size = stream.seek(0, os.SEEK_END)
    stream.seek(0)
    if stream.read(5) != b"%PDF-":
        raise ValueError("PDF başlığı bulunamadı.")
    stream.seek(max(0, size - 1024))
    if not stream.read().rstrip().endswith(b"%%EOF"):
        raise ValueError("PDF eksik veya son işareti geçersiz.")
    stream.seek(0)
    return size


class Upload:
    """Hedef gönderim başında sabitlenir. /to değişse de aktarım devam eder."""

    def __init__(self, connection, target, path, aes_key=None, *, report=None, snapshot=None, group_id=None):
        self.group_id = group_id
        self.snapshot = snapshot
        self.report = report
        self.connection = connection
        self.target = target
        self.path = path
        self.aes_key = aes_key
        self.id = str(uuid4())
        self.cancel = threading.Event()
        self.updated = time.monotonic()
        self.size = self.digest = None
        self.thread = threading.Thread(target=self.run, daemon=True)

    def run(self):
        mode = "SECURE" if self.aes_key is not None else "INSECURE"
        fields = dict(msg_id=self.id, target=self.target, mode=mode,
                      filename=self.path.name)
        start, chunk, end = M.FILE_START, M.FILE_CHUNK, M.FILE_END
        if self.group_id is not None:
            del fields["target"]
            fields["group_id"] = self.group_id
            start, chunk, end = M.GROUP_FILE_START, M.GROUP_FILE_CHUNK, M.GROUP_FILE_END
        started = False
        sent = 0
        try:
            with self.path.open("rb") as stream:
                if self.snapshot:
                    self.snapshot.open()
                self.size = validate_pdf(stream)
                if self.cancel.is_set():
                    return
                self.connection.send(start, total_size=self.size, **fields)
                started = True
                digest = hashlib.sha256()
                index = percent = 0
                while sent < self.size and not self.cancel.is_set():
                    block = stream.read(min(CHUNK_SIZE, self.size - sent))
                    if not block:
                        raise ValueError("Gönderim sırasında dosya kısaldı.")
                    if self.aes_key is not None:
                        iv_b64, payload = encrypt_frame_payload(self.aes_key, block)
                        self.connection.send(chunk, payload, chunk_index=index, iv=iv_b64, **fields)
                    else:
                        self.connection.send(chunk, block, chunk_index=index, **fields)
                    if self.snapshot:
                        self.snapshot.stream.write(block)
                    digest.update(block)
                    sent += len(block)
                    index += 1
                    self.updated = time.monotonic()
                    if sent * 100 // self.size > percent:
                        percent = sent * 100 // self.size
                        if self.report:
                            self.report(percent)
                        else:
                            self.connection.events.put(("pdf", f"[Gönderim] {self.path.name} %{percent}"))
                if self.cancel.is_set():
                    return
                if self.snapshot:
                    self.snapshot.stream.flush()
                self.digest = digest.hexdigest()
                self.connection.send(end, total_size=sent, sha256=self.digest, **fields)
        except (OSError, ValueError) as exc:
            if not self.cancel.is_set():
                self.cancel.set()
                if self.report:
                    self.report(None)
                else:
                    self.connection.events.put(("pdf", f"[HATA] PDF gönderilemedi: {exc}"))
                # Protokolde iptal paketi yok. Eksik aktarımı boyut kontrolüyle kapat.
                if started and sent < self.size:
                    try:
                        self.connection.send(end, total_size=self.size, **fields)
                    except OSError:
                        pass


class Download:
    def __init__(self, folder, header):
        name = header.get("filename")
        self.size = header.get("total_size")
        if not isinstance(name, str) or not name.lower().endswith(".pdf"):
            raise ValueError("Geçersiz PDF adı.")
        if type(self.size) is not int or self.size <= 0:
            raise ValueError("Geçersiz dosya boyutu.")
        # Gönderenin dizin bilgilerini ve Windows için sakıncalı karakterleri at.
        stem = re.sub(r"[^\w .()-]", "_", re.split(r"[\\/]", name)[-1][:-4])
        self.stem = stem[:60].strip(" .") or "belge"
        if re.match(r"^(CON|PRN|AUX|NUL|COM\d|LPT\d)(\.|$)", self.stem, re.I):
            self.stem = "_" + self.stem
        self.received = self.index = self.percent = 0
        self.digest = hashlib.sha256()
        self.updated = time.monotonic()
        folder.mkdir(parents=True, exist_ok=True)
        self.stream = tempfile.NamedTemporaryFile(dir=folder, suffix=".part", delete=False)
        self.temp = Path(self.stream.name)

    def append(self, index, block):
        if type(index) is not int or index != self.index:
            raise ValueError("Parça sırası hatalı.")
        if not 0 < len(block) <= CHUNK_SIZE or self.received + len(block) > self.size:
            raise ValueError("Parça boyutu hatalı.")
        self.stream.write(block)
        self.digest.update(block)
        self.received += len(block)
        self.index += 1
        self.updated = time.monotonic()
        percent = self.received * 100 // self.size
        if percent > self.percent:
            self.percent = percent
            return f"[İndirme] {self.stem}.pdf %{percent}"

    def finish(self, header, destination=None):
        if self.received != self.size or header.get("total_size") != self.size:
            raise ValueError("Dosya boyutu uyuşmuyor.")
        if header.get("sha256") != self.digest.hexdigest():
            raise ValueError("SHA-256 uyuşmuyor.")
        validate_pdf(self.stream)
        self.stream.close()
        if destination is not None:
            os.replace(self.temp, destination)
            return destination
        # Aynı anda iki istemci kaydetse bile mevcut dosyanın üzerine yazma.
        number = 0
        while True:
            suffix = f" ({number})" if number else ""
            dest = self.temp.with_name(f"{self.stem}{suffix}.pdf")
            try:
                os.link(self.temp, dest)
                return dest
            except FileExistsError:
                number += 1
            except OSError:
                # Sabit bağlantı desteklemeyen disklerde de yalnızca yeni dosya aç.
                try:
                    output = dest.open("xb")
                except FileExistsError:
                    number += 1
                    continue
                try:
                    with output, self.temp.open("rb") as source:
                        shutil.copyfileobj(source, output, CHUNK_SIZE)
                except OSError:
                    dest.unlink(missing_ok=True)
                    raise
                return dest

    def discard(self):
        try:
            self.stream.close()
        finally:
            self.temp.unlink(missing_ok=True)


class FileManager:
    """İndirmeleri gönderen ve UUID ile, gönderimi sunucu onayıyla izle."""

    def __init__(self, folder=DOWNLOADS, aes_key=None):
        self.folder = folder
        self.aes_key = aes_key
        self.downloads = {}
        self.upload = None

    def send(self, connection, target, raw_path):
        if not is_peer(target):
            return "[HATA] Tek bir alıcı seçin."
        if self.upload and not self.upload.cancel.is_set():
            return "[HATA] Önce mevcut PDF gönderiminin bitmesini bekle."
        if raw_path[:1] in ('"', "'") and raw_path[-1:] == raw_path[:1]:
            raw_path = raw_path[1:-1]
        try:
            path = Path(raw_path).expanduser()
            valid = path.suffix.lower() == ".pdf" and path.is_file()
        except (OSError, RuntimeError, ValueError):
            valid = False
        if not valid:
            return "[HATA] Geçerli bir .pdf dosyası seç."
        self.upload = Upload(connection, target, path, aes_key=self.aes_key)
        self.upload.thread.start()
        return f"[Gönderim] {path.name} → {target} %0"

    def matches(self, header):
        return self.upload and header.get("msg_id") == self.upload.id

    def reply(self, header):
        upload = self.upload
        if upload.cancel.is_set():
            return
        upload.cancel.set()
        if header["type"] == M.ERROR:
            return "[HATA] PDF: " + header.get("detail", "Aktarım reddedildi.")
        if (header.get("action") == M.FILE_END and header.get("status") == "OK"
                and header.get("relayed_to") == [upload.target]
                and header.get("bytes_received") == upload.size
                and upload.digest and header.get("sha256") == upload.digest):
            return f"[ACK] Sunucu PDF'yi doğruladı ve {upload.target} kullanıcısına iletti."
        return "[HATA] PDF aktarım onayı doğrulanamadı."

    def receive(self, header, payload):
        sender, msg_id = header.get("sender"), header.get("msg_id")
        if not isinstance(sender, str) or not isinstance(msg_id, str):
            return "[HATA] Eksik PDF aktarım kimliği."
        key = sender, msg_id
        try:
            if header["type"] == M.FILE_START:
                UUID(msg_id)
                if key in self.downloads:
                    raise ValueError("Tekrarlanan aktarım kimliği.")
                self.downloads[key] = Download(self.folder, header)
                return f"[İndirme] {sender} kullanıcısından PDF %0"
            transfer = self.downloads.get(key)
            if not transfer:
                return
            if header["type"] == M.FILE_CHUNK:
                chunk_data = payload
                if header.get("mode") == "SECURE":
                    if self.aes_key is None:
                        raise ValueError("Şifreli dosya parçası için AES anahtarı hazır değil.")
                    try:
                        chunk_data = decrypt_frame_payload(self.aes_key, header.get("iv"), payload)
                    except SecurityError as exc:
                        raise ValueError(exc.detail) from exc
                return transfer.append(header.get("chunk_index"), chunk_data)
            path = transfer.finish(header)
            self._remove(key)
            return f"[PDF] {sender} gönderdi. SHA-256 doğrulandı: {path}"
        except (OSError, ValueError) as exc:
            self._remove(key)
            return f"[HATA] PDF alınamadı: {exc}"

    def _remove(self, key):
        transfer = self.downloads.pop(key, None)
        if transfer:
            try:
                transfer.discard()
            except OSError as exc:
                print(f"[HATA] Geçici dosya temizlenemedi: {exc}")

    def expire(self, notify=None):
        if notify is None:
            notify = lambda sender, message: print(message)
        now = time.monotonic()
        for key, transfer in list(self.downloads.items()):
            if now - transfer.updated > TIMEOUT:
                self._remove(key)
                notify(key[0], f"[HATA] {key[0]} tarafından gönderilen PDF zaman aşımına uğradı.")
        if self.upload and not self.upload.cancel.is_set() and now - self.upload.updated > TIMEOUT:
            self.upload.cancel.set()
            notify(None, "[HATA] PDF gönderimi zaman aşımına uğradı.")

    def close(self):
        if self.upload:
            self.upload.cancel.set()
        for key in list(self.downloads):
            self._remove(key)
