from server import tls
import socket
import threading
import uuid

from server.protocol import MessageType as M, ProtocolError, read_frame, send_frame
from server.security import encrypt_frame_payload
from .direct import is_peer


class Connection:
    """TCP verilerini tek dinleyiciyle okuyup arayüzün olay kuyruğuna iletir."""

    def __init__(self, host, port, events, *, secure=True):
        self.events = events
        self.secure = secure
        self.sock = tls.connect(host, port) if secure else socket.create_connection((host, port), timeout=8)
        self.sock.settimeout(None)
        self.send_lock = threading.Lock()
        self.closed = threading.Event()
        self.listener = threading.Thread(target=self._listen)
        self.listener.start()

    def send(self, action, payload=b"", *, msg_id=None, aes_key=None, **fields):
        """send_frame, encode_frame ile paketi oluşturur ve kilitle gönderir."""
        # Aynı PDF'nin tüm parçaları sunucuda tek kimlikle izlenir.
        if action in (M.TEXT, M.PDF, M.FILE_START, M.FILE_CHUNK, M.FILE_END):
            if not is_peer(fields.get("target")):
                raise ValueError("Tek bir alıcı seçin.")
        if not self.secure and (action in (M.LOGIN, M.SIGN_UP) or "password" in fields or "confirm" in fields):
            raise ValueError("Demo bağlantısında parola gönderilemez.")
        msg_id = msg_id or str(uuid.uuid4())
        header = {"type": action, "msg_id": msg_id, **fields}
        # Kimlik ve hedef kesinleşince başlığı AAD olarak bağla.
        if aes_key is not None:
            header, payload = encrypt_frame_payload(aes_key, header, payload)
        elif header.get("mode") == "SECURE":
            raise ValueError("Şifreleme anahtarı eksik.")
        send_frame(self.sock, self.send_lock, header, payload)
        return msg_id

    def _listen(self):
        try:
            while not self.closed.is_set():
                header, payload = read_frame(self.sock)
                self.events.put(("packet", (header, payload)))
        except (EOFError, OSError, ProtocolError) as exc:
            if not self.closed.is_set():
                self.events.put(("disconnect", str(exc)))

    def close(self):
        """Bekleyen recv çağrısını uyandır ve dinleyicinin bitmesini bekle."""
        self.closed.set()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        self.sock.close()
        self.listener.join()
