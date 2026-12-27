import os
from pathlib import Path
import tempfile
from unittest.mock import patch

from server import tls
from client.signing import client_key
from crypto.signatures import public_hex, sign
from server.protocol import encode_frame, read_frame


def setup_tls(case):
    tmp = tempfile.TemporaryDirectory()
    case.addCleanup(tmp.cleanup)
    root = Path(tmp.name)
    env = patch.dict(os.environ, USERPROFILE=str(root), HOME=str(root), SMS_TLS_CERT=str(root / "test.crt"), SMS_TLS_KEY=str(root / "test.key"))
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
    sock.signer, save = client_key(sock, name, "test123")
    if save:
        save()
    sock.username = name
    reply = request(sock, "LOGIN", username=name, password="test123", signing_key=public_hex(sock.signer))
    assert reply["type"] == "ACK" and reply["mode"] == "secure", reply
    return sock


def signed(sock, header, payload):
    fields = dict(header, sender=sock.username)
    sign(sock.signer, fields, payload)
    return dict(header, signature=fields["signature"])
