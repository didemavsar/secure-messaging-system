import socket
import threading
import uuid

from server.protocol import ProtocolError, read_frame, send_frame


class Connection:
    """TCP verilerini tek dinleyiciyle okuyup arayüzün olay kuyruğuna iletir."""

    def __init__(self, host, port, events):
        self.events = events
        self.sock = socket.create_connection((host, port), timeout=8)
        self.sock.settimeout(None)
        self.send_lock = threading.Lock()
        self.closed = threading.Event()
        self.listener = threading.Thread(target=self._listen)
        self.listener.start()

    def send(self, action, payload=b"", **fields):
        """send_frame, encode_frame ile paketi oluşturur ve kilitle gönderir."""
        msg_id = str(uuid.uuid4())
        header = {"type": action, "msg_id": msg_id, **fields}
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
