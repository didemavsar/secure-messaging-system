"""4 anahtar dağıtım yöntemi için 10 ölçümlü performans ve paket boyutu karşılaştırması."""

from pathlib import Path
import socket
import statistics
import tempfile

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


def _measure_single_kex(host: str, port: int, client_id: str, algorithm: str) -> dict:
    with socket.create_connection((host, port), timeout=15.0) as sock:
        sock.sendall(encode_frame({"type": MessageType.REGISTER, "client_id": client_id}))
        reg_ack, _ = read_frame(sock)
        if reg_ack.get("type") != MessageType.ACK:
            raise RuntimeError(f"REGISTER başarısız: {reg_ack}")

        sock.sendall(
            encode_frame(
                {
                    "type": MessageType.KEY_EXCHANGE_INIT,
                    "algorithm": algorithm,
                    "msg_id": f"bench-{client_id}",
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
                    "msg_id": f"bench-{client_id}",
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
    with tempfile.TemporaryDirectory() as tmp_dir:
        config = ServerConfig(
            host="127.0.0.1",
            port=0,
            mode="secure",
            received_dir=Path(tmp_dir),
        )
        server = RelayServer(config)
        server.start()
        try:
            summary: list[tuple[str, float, float, float]] = []
            for algo in ALGORITHMS:
                rows = [
                    _measure_single_kex("127.0.0.1", server.port, f"{algo}-{i}", algo)
                    for i in range(1, trials + 1)
                ]
                avg_keygen = statistics.mean(r["keygen_ms"] for r in rows)
                avg_exchange = statistics.mean(r["exchange_ms"] for r in rows)
                avg_bytes = statistics.mean(r["packet_bytes"] for r in rows)
                summary.append((algo, avg_keygen, avg_exchange, avg_bytes))

                print(f"\n--- {algo} ({trials} Ölçüm) ---")
                for idx, r in enumerate(rows, 1):
                    print(
                        f"  #{idx:02d}: keygen={r['keygen_ms']:.3f} ms | "
                        f"exchange={r['exchange_ms']:.3f} ms | packet={r['packet_bytes']} B"
                    )

            print("\n=== RAPOR TABLOSU (10 Ölçüm Ortalaması) ===")
            print("| Yöntem | Anahtar Üretme (ms) | Anahtar Değişimi (ms) | Paket Boyutu (byte) |")
            print("|---|---:|---:|---:|")
            for algo, kg, ex, pb in summary:
                print(f"| {algo} | {kg:.3f} | {ex:.3f} | {pb:.1f} |")
        finally:
            server.stop()


if __name__ == "__main__":
    run_benchmark()
