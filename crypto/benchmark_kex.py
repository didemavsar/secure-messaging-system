"""4 anahtar dağıtım yöntemi için 10 ölçümlü performans ve paket boyutu karşılaştırması."""

from pathlib import Path
import os
import secrets
import statistics
import tempfile

from unittest.mock import patch

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from server import tls
from crypto.signatures import public_hex
from crypto.key_exchange import process_key_exchange_challenge
from server.config import ServerConfig
from server.protocol import KeyExchangeAlgorithm, MessageType, encode_frame, read_frame
from server.relay_server import RelayServer

ALGORITHMS = [
    KeyExchangeAlgorithm.RSA_2048,
    KeyExchangeAlgorithm.DH_2048,
    KeyExchangeAlgorithm.ECDH,
    KeyExchangeAlgorithm.ML_KEM_768,
]
TRIALS = 10


def _login(sock):
    password = secrets.token_urlsafe(24)
    credentials = dict(username="Benchmark", password=password,
                       signing_key=public_hex(Ed25519PrivateKey.generate()))
    for action in (MessageType.REGISTER, MessageType.LOGIN):
        header = {"type": action, **credentials}
        if action == MessageType.REGISTER:
            header["confirm"] = password
        sock.sendall(encode_frame(header))
        reply, _ = read_frame(sock)
        if reply.get("type") != MessageType.ACK or reply.get("action") != action:
            raise RuntimeError(f"{action} başarısız: {reply}")


def _measure_single_kex(sock, trial: int, algorithm: str) -> dict:
    sock.sendall(
        encode_frame(
            {
                "type": MessageType.KEY_EXCHANGE_INIT,
                "algorithm": algorithm,
                "msg_id": f"bench-{trial}",
            }
        )
    )
    ch_h, _ = read_frame(sock)
    if ch_h.get("type") != MessageType.KEY_EXCHANGE_CHALLENGE:
        raise RuntimeError(f"Challenge bekleniyordu: {ch_h}")

    _, finish_fields = process_key_exchange_challenge(ch_h, algorithm=algorithm)

    sock.sendall(
        encode_frame(
            {
                "type": MessageType.KEY_EXCHANGE_FINISH,
                "msg_id": f"bench-{trial}",
                **finish_fields,
            }
        )
    )
    ack_h, _ = read_frame(sock)
    if ack_h.get("type") != MessageType.ACK or ack_h.get("action") != "KEY_EXCHANGE":
        raise RuntimeError(f"KEY_EXCHANGE ACK hatası: {ack_h}")

    return {
        "keygen_ms": float(ack_h["keygen_ms"]),
        "exchange_ms": float(ack_h["exchange_ms"]),
        "packet_bytes": int(ack_h["packet_bytes"]),
    }


def run_benchmark(trials: int = TRIALS) -> None:
    if trials < 1:
        raise ValueError("Ölçüm sayısı pozitif olmalı.")
    with tempfile.TemporaryDirectory() as tmp_dir:
        root = Path(tmp_dir)
        config = ServerConfig(host="127.0.0.1", port=0, mode="secure",
                              received_dir=root / "received", users_file=root / "users.json")
        with patch.dict(os.environ, SMS_TLS_CERT=str(root / "server.crt"),
                        SMS_TLS_KEY=str(root / "server.key")):
            tls.provision()
            server = RelayServer(config)
            server.start()
            try:
                with tls.connect(config.host, server.port, timeout=15) as sock:
                    _login(sock)
                    print(f"\nRAPOR TABLOSU ({trials} ölçüm ortalaması)")
                    print("| Yöntem | Anahtar üretimi (ms) | Anahtar değişimi (ms) | Paket boyutu (byte) |")
                    print("|---|---:|---:|---:|")
                    for algo in ALGORITHMS:
                        rows = [_measure_single_kex(sock, i, algo) for i in range(1, trials + 1)]
                        kg = statistics.mean(r["keygen_ms"] for r in rows)
                        ex = statistics.mean(r["exchange_ms"] for r in rows)
                        pb = statistics.mean(r["packet_bytes"] for r in rows)
                        print(f"| {algo} | {kg:.3f} | {ex:.3f} | {pb:.1f} |")
            finally:
                server.stop()


if __name__ == "__main__":
    run_benchmark()
