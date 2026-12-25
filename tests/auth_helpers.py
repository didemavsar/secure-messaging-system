import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from server import tls
from server.protocol import encode_frame, read_frame


def setup_tls(case):
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    env = patch.dict(os.environ, SMS_TLS_CERT=str(root / "test.crt"), SMS_TLS_KEY=str(root / "test.key"))
    env.start()
    case.addCleanup(env.stop)
    tls.provision()


def request(sock, action, **fields):
    sock.sendall(encode_frame({"type": action, **fields}))
    return read_frame(sock)[0]


def logged_in(port, name):
    sock = tls.connect("127.0.0.1", port)
    reply = request(sock, "REGISTER", username=name, password="test123", confirm="test123")
    assert reply.get("code") == "USERNAME_TAKEN" or reply["type"] == "ACK", reply
    reply = request(sock, "LOGIN", username=name, password="test123")
    assert reply["type"] == "ACK" and reply["mode"] == "secure", reply
    return sock
