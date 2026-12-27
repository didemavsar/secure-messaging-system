"""GUI PDF kartları. Sunucu arşivini okuyacak komut olmadığından kaynak
istemci, istenen parçaları mevcut birebir metin kanalıyla iletir.
"""
from pathlib import Path
from server.security import SecurityError
from .group_chat import GroupKey
import base64
import json
from crypto.key_exchange import decrypt_frame_payload
from crypto.signatures import pdf_summary, sign, verify
import re
import time
import tempfile
from queue import Empty, Queue
from threading import Thread
from uuid import uuid4

from PySide6.QtCore import QObject, Signal
from server.protocol import MessageType as M
from .file_manager import Download, Upload, TIMEOUT

# Base64 sonrasında da 64 KiB çerçeve başlığı sınırının altında kalır.
BLOCK = 32768
SENDING = "Gönderiliyor..."
DOWNLOADING = "İndiriliyor..."


def size_text(size):
    if size < 1024:
        return f"{size} bayt"
    if size < 1024**2:
        return f"{size / 1024:.1f} KB"
    return f"{size / 1024**2:.2f} MB"


class Snapshot:
    """Gönderim anındaki baytları yalnız bu oturum için sakla."""
    def __init__(self):
        self.stream = None

    def open(self):
        self.stream = tempfile.TemporaryFile()

    def close(self):
        if self.stream:
            self.stream.close()


class Card(QObject):
    changed = Signal()

    def __init__(self, peer, name, size, source=None):
        super().__init__()
        self.peer, self.name, self.size = peer, name, size
        self.source = source
        self.saved = self.inbox = None
        self.token = self.digest = self.request = None
        self.update("")

    def update(self, status, percent=0, failed=False):
        self.status, self.percent, self.failed = status, percent, failed
        self.changed.emit()


def send_packet(conn, peer, op, token, aes_key, msg_id=None, **fields):
    mid = msg_id or "pdf/" + uuid4().hex
    packet = dict(halka_pdf=op, token=token, **fields)
    if aes_key is None:
        conn.send(M.TEXT, target=peer, mode="INSECURE", msg_id=mid, **packet)
    else:
        # Başlık şifrelenmez. Dosya içeriğini ve erişim bilgisini gövdede taşı.
        if op == "offer":
            # Geçmişte erişim kodu tutulmaz. Gösterilecek metni ayrıca imzala.
            summary = dict(type=M.TEXT, msg_id=mid, sender=conn.username, target=peer)
            sign(conn.signer, summary, pdf_summary(packet).encode())
            packet["summary_signature"] = summary["signature"]
        conn.send(M.TEXT, json.dumps(packet).encode(), target=peer, aes_key=aes_key,
                  msg_id=mid, halka_pdf=True)


class Cards:
    def __init__(self, window):
        self.window = window
        self.outgoing, self.incoming = {}, {}
        self.serving = set()
        self.active = None
        self.transfers = {}
        self.cache = None

    def upload(self, card):
        w = self.window
        if (not card.name.lower().endswith(".pdf") or not card.name.isprintable()
                or ":" in card.name or "\\" in card.name or len(card.name) > 255):
            card.update("Geçersiz PDF adı.", failed=True)
            return
        if card.token:
            card.update("Gönderildi")
            self.control(card, "offer", filename=card.name, total_size=card.size,
                         sha256=card.digest)
            return
        if self.active:
            card.update("Başka bir gönderim sürüyor.", failed=True)
            return
        group = isinstance(card.peer, GroupKey)
        recipients = w.groups.data.get(card.peer, {}).get("members", []) if group else [card.peer]
        if not w.online.intersection(recipients):
            card.update("Alıcı çevrim dışı.", failed=True)
            return
        events = w.events
        # Sunucu her yüklemeyi hedefe yansıtır. Alıcıya yalnız bildirim gider.
        card.snapshot = None if group else Snapshot()
        job = Upload(w.connection, w.me, card.source, aes_key=w.aes_key, snapshot=card.snapshot,
                     group_id=card.peer.id if group else None)
        mid = job.id
        job.report = lambda p: events.put(("upload", (mid, p)))
        self.active = (job, card)
        card.update(SENDING)
        job.thread.start()

    def progress(self, mid, percent):
        if self.active and self.active[0].id == mid:
            job, card = self.active
            if percent is None:
                self.active = None
                if card.snapshot:
                    card.snapshot.close()
                card.update("PDF okunamadı veya gönderilemedi.", failed=True)
            else:
                card.update(SENDING, percent)

    def expire(self):
        for key, transfer in list(self.transfers.items()):
            if time.monotonic() - transfer.updated > TIMEOUT:
                self.transfers.pop(key).discard()
        if self.active and time.monotonic() - self.active[0].updated > TIMEOUT:
            job, card = self.active
            job.cancel.set()
            self.active = None
            card.update("Gönderim zaman aşımına uğradı.", failed=True)

    def reply(self, h):
        mid = h.get("msg_id")
        if self.active and mid == self.active[0].id:
            job, card = self.active
            self.active = None
            job.cancel.set()
            expected = M.GROUP_FILE_END if job.group_id else M.FILE_END
            if (h["type"] != M.ACK or h.get("action") != expected
                    or h.get("status") != "OK" or not job.digest
                    or h.get("sha256") != job.digest or h.get("bytes_received") != job.size):
                if card.snapshot:
                    card.snapshot.close()
                card.update("Sunucu kaydı doğrulanamadı.", failed=True)
                return True
            if job.group_id:
                count = len(h.get("relayed_to", []))
                card.size = job.size
                card.update(f"{count} kişiye iletildi" if count else "İletilemedi.", failed=not count)
                return True
            card.token, card.digest, card.size = uuid4().hex, job.digest, job.size
            self.outgoing[card.peer, card.token] = card
            card.update("Gönderildi")
            self.control(card, "offer", filename=card.name, total_size=card.size,
                         sha256=card.digest)
            return True
        if isinstance(mid, str) and mid.startswith("pdf/"):
            if h["type"] == M.ERROR:
                for card in self.outgoing.values():
                    if getattr(card, "notice", None) == mid:
                        card.update("Bildirim gönderilemedi.", failed=True)
                for card in self.incoming.values():
                    if card.inbox and card.request == mid:
                        card.inbox.put(None)
            return True
        return False

    def control(self, card, op, **fields):
        mid = "pdf/" + uuid4().hex
        if op == "offer":
            card.notice = mid
        elif op == "get":
            card.request = fields["request"] = mid
        self.window.commands.put(dict(peer=card.peer, op=op, aes_key=self.window.aes_key,
                                       token=card.token, msg_id=mid, **fields))

    def packet(self, h):
        peer, op, token = h["sender"], h["halka_pdf"], h.get("token")
        if not isinstance(token, str) or not re.fullmatch("[0-9a-f]{32}", token):
            return
        key = peer, token
        if op == "offer":
            name, size, digest = h.get("filename"), h.get("total_size"), h.get("sha256")
            if (not isinstance(name, str) or len(name) > 255 or not name.isprintable()
                    or not name.lower().endswith(".pdf") or ":" in name or "/" in name or "\\" in name
                    or type(size) is not int or size <= 0 or not isinstance(digest, str)
                    or not re.fullmatch("[0-9a-f]{64}", digest)):
                return
            if key not in self.incoming:
                card = Card(peer, name, size)
                card.token, card.digest = token, digest
                self.incoming[key] = card
                self.window.record(peer, peer, card)
            self.control(self.incoming[key], "receipt")
        elif op == "receipt" and key in self.outgoing:
            self.outgoing[key].update("İletildi")
        elif op == "get" and key in self.outgoing:
            request = h.get("request")
            if not isinstance(request, str) or not re.fullmatch("pdf/[0-9a-f]{32}", request):
                return
            card = self.outgoing[key]
            if key in self.serving:
                self.control(card, "error", request=request)
                return
            self.serving.add(key)
            Thread(target=serve, args=(self.window.connection, card, request, card.snapshot.stream, self.window.aes_key), daemon=True).start()
        elif op in ("block", "error") and key in self.incoming:
            card = self.incoming[key]
            if card.inbox and h.get("request") == card.request:
                card.inbox.put(h if op == "block" else None)

    def group_packet(self, h, payload):
        w = self.window
        gid, sender, mid = h.get("group_id"), h.get("sender"), h.get("msg_id")
        if not all(isinstance(v, str) and v for v in (gid, sender, mid)):
            return
        peer = GroupKey(gid)
        if sender not in w.groups.data.get(peer, {}).get("members", []):
            return
        key = peer, sender, mid
        try:
            if w.aes_key is not None:
                payload = decrypt_frame_payload(w.aes_key, h, payload)
                verify(h, payload)
            elif h.get("mode") == "SECURE":
                raise ValueError
            if h["type"] == M.GROUP_FILE_START:
                if key in self.transfers:
                    raise ValueError
                if self.cache is None:
                    self.cache = tempfile.TemporaryDirectory()
                self.transfers[key] = Download(Path(self.cache.name), h)
                return
            transfer = self.transfers.get(key)
            if transfer is None:
                return
            if h["type"] == M.GROUP_FILE_CHUNK:
                transfer.append(h.get("chunk_index"), payload)
                return
            path = transfer.finish(h)
            self.transfers.pop(key).discard()
            card = Card(peer, transfer.stem + ".pdf", transfer.size)
            card.cached = path
            card.digest = transfer.digest.hexdigest()
            w.record(peer, sender, card)
        except (ValueError, OSError, SecurityError):
            if key in self.transfers:
                self.transfers.pop(key).discard()
            w.show_error("Grup PDF dosyası alınamadı.")

    def download(self, card, path):
        if card.inbox:
            return
        card.inbox = Queue()
        card.update(DOWNLOADING)
        if isinstance(card.peer, GroupKey):
            Thread(target=save_cached, args=(self.window.events, card, path), daemon=True).start()
            return
        self.control(card, "get")
        Thread(target=save, args=(self.window.events, card, card.inbox, path), daemon=True).start()

    def close(self):
        for transfer in self.transfers.values():
            transfer.discard()
        self.transfers.clear()
        if self.cache:
            self.cache.cleanup()
        if self.active:
            self.active[0].cancel.set()
        for card in self.outgoing.values():
            card.snapshot.close()
        for card in self.incoming.values():
            if card.inbox:
                card.inbox.put(None)


def serve(conn, card, request, stream, aes_key):
    try:
        stream.seek(0)
        remaining = card.size
        index = 0
        while remaining:
            block = stream.read(min(BLOCK, remaining))
            if not block:
                raise ValueError
            send_packet(conn, card.peer, "block", card.token, aes_key, request=request,
                        index=index, data=base64.b64encode(block).decode("ascii"))
            remaining -= len(block)
            index += 1
    except (OSError, ValueError):
        try:
            send_packet(conn, card.peer, "error", card.token, aes_key, request=request)
        except OSError:
            pass
    finally:
        conn.events.put(("served", (card.peer, card.token)))


def save_cached(events, card, destination):
    result = transfer = None
    try:
        transfer = Download(destination.parent, dict(filename=card.name, total_size=card.size))
        with card.cached.open("rb") as stream:
            while block := stream.read(BLOCK):
                if transfer.append(transfer.index, block):
                    events.put(("saving", (card, transfer.percent)))
        result = transfer.finish(dict(total_size=card.size, sha256=card.digest), destination)
    except (OSError, ValueError):
        pass
    finally:
        if transfer:
            transfer.discard()
        events.put(("saved", (card, result)))


def save(events, card, inbox, destination):
    transfer = None
    result = None
    try:
        transfer = Download(destination.parent, dict(filename=card.name, total_size=card.size))
        while transfer.received < card.size:
            h = inbox.get(timeout=TIMEOUT)
            if not h:
                raise ValueError
            block = base64.b64decode(h.get("data"), validate=True)
            if transfer.append(h.get("index"), block):
                events.put(("saving", (card, transfer.percent)))
        result = transfer.finish(dict(total_size=card.size, sha256=card.digest), destination)
    except (Empty, OSError, TypeError, ValueError):
        pass
    finally:
        events.put(("saved", (card, result)))
        if transfer:
            transfer.discard()
