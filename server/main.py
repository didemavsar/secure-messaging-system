import argparse
import logging
from pathlib import Path
import sys

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from server.config import DEFAULT_DB_PATH, ServerConfig
from server.relay_server import RelayServer


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    defaults = ServerConfig()
    parser = argparse.ArgumentParser(description="Güvenli Haberleşme TCP Sunucusu")
    parser.add_argument("--host", default=defaults.host, help="Dinlenecek IP adresi")
    parser.add_argument("--port", type=int, default=defaults.port, help="Dinlenecek TCP port numarası")
    parser.add_argument("--mode", choices=["both", "secure", "insecure"], default="both",
                        help="both: istemci giriş ekranında modu seçer (varsayılan). secure/insecure: tek mod")
    parser.add_argument("--received-dir", type=Path, default=defaults.received_dir, help="PDF kayıt klasörü")
    parser.add_argument("--db", type=Path, default=DEFAULT_DB_PATH, help="SQLite mesaj veritabanı")
    parser.add_argument("--history-limit", type=int, default=defaults.history_limit,
                        help="Sohbet başına saklanan son mesaj sayısı")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s [%(levelname)s] %(message)s",
        datefmt="%H:%M:%S",
    )
    args = parse_args(argv)

    def config(mode):
        return ServerConfig(
            host=args.host,
            port=args.port,
            mode=mode,
            received_dir=args.received_dir if mode == "secure" else args.received_dir / "demo",
            db_path=args.db if mode == "secure" else None,
            history_limit=args.history_limit,
        )

    if args.mode == "both":
        # Güvenli ve demo kullanıcıları ayrı tutulur: birbirlerini görmez ve mesajlaşamaz.
        server = RelayServer(config("secure"), demo=RelayServer(config("insecure")))
    else:
        server = RelayServer(config(args.mode))
    server.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
