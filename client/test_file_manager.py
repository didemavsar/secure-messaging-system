"""Gerçek TCP sunucusu ve iki istemciyle PDF aktarım testleri."""

import hashlib
import tempfile
import threading
import time
import unittest
from pathlib import Path
from queue import Queue
from uuid import uuid4

from server.config import ServerConfig
from server.protocol import MessageType as M
from server.relay_server import InsecureRelayServer
from .connection import Connection
from .file_manager import CHUNK_SIZE, TIMEOUT
from .main import handle_line
from .message_handler import MessageHandler


class PdfTest(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(dir=Path(__file__).parent)
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.server = InsecureRelayServer(ServerConfig(
            mode="insecure", host="127.0.0.1", port=0, received_dir=self.root / "server"))
        self.server.start()
        self.addCleanup(self.server.stop)
        self.clients = {}
        for name in ("Ada", "Ece"):
            conn = Connection("127.0.0.1", self.server.port, Queue(), secure=False)
            state = MessageHandler()
            state.files.folder = self.root / name
            self.addCleanup(conn.close)
            self.addCleanup(state.files.close)
            self.clients[name] = state, conn
            state.request(conn, M.REGISTER, client_id=name)
            self.next_event(name)
            self.assertEqual(state.username, name)

    def next_event(self, name):
        state, conn = self.clients[name]
        kind, data = conn.events.get(timeout=5)
        if kind == "pdf":
            return kind, data
        self.assertEqual(kind, "packet")
        header, payload = data
        if header["type"] == M.FILE_CHUNK:
            self.assertLessEqual(len(payload), CHUNK_SIZE)
        return header["type"], state.handle_packet(header, payload) or ""

    def test_direct_delivery_only(self):
        state = MessageHandler()
        header = dict(type=M.TEXT, sender="Ada")
        self.assertIsNone(state.handle_packet(header, b"hello"))
        state.username = "Ece"
        for extra in ({}, {"target": "auto"}, {"target": "other"},
                      {"target": "Can"}, {"target": "Ece", "group_id": "g"}):
            self.assertIsNone(state.handle_packet({**header, **extra}, b"hello"))
        self.assertIn("Ada: hello", state.handle_packet(dict(header, target="Ece"), b"hello"))

    def test_bidirectional(self):
        # İlk parçadan sonra iki gönderimi de beklet. Mesajlar dosya bitmeden ulaşmalı.
        resume = threading.Event()
        self.addCleanup(resume.set)

        def pause_after_chunk(send):
            def wrapped(action, *args, **kwargs):
                result = send(action, *args, **kwargs)
                if action == M.FILE_CHUNK and kwargs["chunk_index"] == 0:
                    resume.wait(10)
                return result
            return wrapped

        contents = {}
        for name, peer in (("Ada", "Ece"), ("Ece", "Ada")):
            state, conn = self.clients[name]
            folder = state.files.folder
            folder.mkdir()
            path = folder / "ders notu.pdf"
            contents[name] = b"%PDF-1.4\n" + name.encode() * CHUNK_SIZE + b"\n%%EOF"
            path.write_bytes(contents[name])
            conn.send = pause_after_chunk(conn.send)
            handle_line("/to " + peer, state, conn)
            handle_line(f'/pdf "{path}"', state, conn)

        for name, (state, conn) in self.clients.items():
            while self.next_event(name)[0] != M.FILE_CHUNK:
                pass
            handle_line("Merhaba", state, conn)

        for name in self.clients:
            seen = set()
            while seen != {M.ACK, M.TEXT}:
                kind, message = self.next_event(name)
                if kind == M.ACK:
                    self.assertIn("[ACK] Mesaj", message)
                    seen.add(kind)
                elif kind == M.TEXT:
                    self.assertIn("Merhaba", message)
                    seen.add(kind)
                else:
                    self.assertEqual(kind, "pdf")
        resume.set()

        for name, peer in (("Ada", "Ece"), ("Ece", "Ada")):
            state, _ = self.clients[name]
            messages = []
            deadline = time.monotonic() + 8
            while time.monotonic() < deadline:
                kind, message = self.next_event(name)
                messages.append(message)
                self.assertNotIn("[HATA]", message)
                if not state.files.downloads and state.files.upload.cancel.is_set():
                    break
            output = "\n".join(messages)
            self.assertIn("[ACK] Sunucu", output)
            self.assertEqual(output.count("%100"), 2)
            folder = state.files.folder
            self.assertEqual((folder / "ders notu.pdf").read_bytes(), contents[name])
            self.assertEqual((folder / "ders notu (1).pdf").read_bytes(), contents[peer])
            self.assertFalse(list(folder.glob("*.part")))

    def test_errors(self):
        state, conn = self.clients["Ada"]
        path = self.root / "test.pdf"
        path.write_bytes(b"yanlis")
        state.files.send(conn, "Ece", str(path))
        self.assertIn("[HATA]", self.next_event("Ada")[1])
        path.write_bytes(b"%PDF-1.4\n%%EOF")
        state.files.send(conn, "Offline", str(path))
        while True:
            kind, message = self.next_event("Ada")
            if kind == M.ERROR:
                self.assertIn("[HATA]", message)
                break
        # Sunucunun sıradaki paketleri de işlemesini bekle ve oturumu doğrula.
        state.files.upload.thread.join(timeout=2)
        state.request(conn, M.LIST_CLIENTS)
        while state.pending:
            kind, message = self.next_event("Ada")
        self.assertIn("Ece", message)

    def test_incomplete(self):
        files = self.clients["Ece"][0].files
        data = b"%PDF-1.4\n%%EOF"
        header = dict(sender="Ada", msg_id=str(uuid4()), filename="a.pdf",
                      total_size=len(data), sha256=hashlib.sha256(b"wrong").hexdigest())
        for case in ("hash", "order", "timeout", "disconnect"):
            files.receive(dict(header, type=M.FILE_START), b"")
            result = files.receive(dict(header, type=M.FILE_CHUNK,
                                        chunk_index=int(case == "order")), data)
            if case == "hash":
                result = files.receive(dict(header, type=M.FILE_END), b"")
                self.assertIn("SHA-256", result)
            elif case == "order":
                self.assertIn("[HATA]", result)
            elif case == "timeout":
                next(iter(files.downloads.values())).updated -= TIMEOUT + 1
                files.expire()
            else:
                files.close()
            self.assertFalse(files.downloads)
            self.assertFalse(list(files.folder.iterdir()))
