from getpass import getpass
import threading
from queue import Empty, Queue

from crypto.key_exchange import SUPPORTED_KEX_ALGORITHMS
from server.protocol import KeyExchangeAlgorithm, MessageType
from .connection import Connection
from .message_handler import MessageHandler, chat_line


HELP = """/list     Çevrim içi kullanıcıları yenile
/to Ayse  Alıcı seç veya değiştir
/pdf yol  Seçili alıcıya PDF gönder (örnek: /pdf "ders notu.pdf")
/kex ad   Anahtar dağıtımı yöntemini değiştir (ECDH, DH-2048, RSA-2048, ML-KEM-768)
/help     Komutları göster
/exit     Çık
Alıcı seçtikten sonra mesajını yazıp Enter'a bas."""

_KEX_CHOICES = {
    "1": KeyExchangeAlgorithm.ECDH,
    "ecdh": KeyExchangeAlgorithm.ECDH,
    "ecc": KeyExchangeAlgorithm.ECDH,
    "2": KeyExchangeAlgorithm.DH_2048,
    "dh": KeyExchangeAlgorithm.DH_2048,
    "dh-2048": KeyExchangeAlgorithm.DH_2048,
    "3": KeyExchangeAlgorithm.RSA_2048,
    "rsa": KeyExchangeAlgorithm.RSA_2048,
    "rsa-2048": KeyExchangeAlgorithm.RSA_2048,
    "4": KeyExchangeAlgorithm.ML_KEM_768,
    "kyber": KeyExchangeAlgorithm.ML_KEM_768,
    "ml-kem-768": KeyExchangeAlgorithm.ML_KEM_768,
}


def parse_kex_choice(raw):
    value = raw.strip()
    if not value:
        return KeyExchangeAlgorithm.ECDH
    return _KEX_CHOICES.get(value.lower())


def read_port():
    while True:
        value = input("Port [5555]: ").strip() or "5555"
        if value.isdecimal() and len(value) <= 5 and 1 <= int(value) <= 65535:
            return int(value)
        print("[HATA] 1 ile 65535 arasında bir port gir.")


def read_kex_algorithm():
    print("Anahtar dağıtım yöntemleri: 1) ECDH (ECC)  2) DH-2048 (Diffie-Hellman)  3) RSA-2048  4) ML-KEM-768 (Kyber)")
    while True:
        raw = input("Güvenli mod yöntemi [ECDH]: ")
        algo = parse_kex_choice(raw)
        if algo in SUPPORTED_KEX_ALGORITHMS:
            return algo
        print("[HATA] Geçerli bir yöntem seç (1-4 veya ECDH, DH-2048, RSA-2048, ML-KEM-768).")


def read_keyboard(events):
    """Sunucu kapanırsa ana döngü Enter tuşunu beklemeden çıkabilsin."""
    try:
        while True:
            line = input()
            events.put(("input", line))
            if line.strip() == "/exit":
                return
    except EOFError:
        events.put(("input", "/exit"))


def handle_line(line, state, connection):
    command = line.strip()
    if command == "/help":
        print(HELP)
    elif command == "/list":
        state.request(connection, MessageType.LIST_CLIENTS)
    elif command == "/kex" or command.startswith("/kex "):
        raw_algo = command[4:].strip()
        algo = parse_kex_choice(raw_algo) if raw_algo else state.kex_algorithm
        if not algo:
            print("[HATA] Yöntem: ECDH, DH-2048, RSA-2048 veya ML-KEM-768")
            return
        if state.server_mode != "secure":
            state.kex_algorithm = algo
            print(f"[BİLGİ] Sunucu güvensiz modda. Yöntem seçimi kaydedildi: {algo}")
            return
        state.start_key_exchange(connection, algo)
        print(f"[GÜVENLİ MOD] {algo} ile anahtar dağıtımı başlatılıyor...")
    elif command == "/to" or command.startswith("/to "):
        target = command[3:].strip()
        # Sunucu auto ve other hedeflerini toplu gönderim olarak yorumlar.
        if target in ("", state.username, "auto", "other"):
            print("[HATA] Başka bir kullanıcı seç. Örnek: /to Ayse")
            return
        state.target = target
        print(f"Alıcı: {target}")
    elif command == "/pdf" or command.startswith("/pdf "):
        path = command[4:].strip()
        if not state.target:
            print("Önce /to kullanıcı_adı ile bir alıcı seç.")
        elif not path:
            print('Kullanım: /pdf "dosya yolu.pdf"')
        elif state.server_mode == "secure" and state.aes_key is None:
            print("[HATA] Güvenli modda PDF göndermeden önce anahtar dağıtımı tamamlanmalıdır.")
        else:
            print(state.files.send(connection, state.target, path))
    elif command.startswith("/"):
        print("[HATA] Bilinmeyen komut. Komutlar için /help yaz.")
    elif not command:
        print("[HATA] Boş mesaj gönderilemez.")
    elif not state.target:
        print("Önce /to kullanıcı_adı ile bir alıcı seç.")
    else:
        try:
            state.send_text(connection, state.target, line)
        except ValueError as exc:
            print(f"[HATA] {exc}")
            return
        print(chat_line(state.username, line))


def run_session(connection, events, username, kex_algorithm=KeyExchangeAlgorithm.ECDH):
    """Klavye ve ağ olaylarını sırayla işleyerek tek bir oturum durumu tut."""
    state = MessageHandler(kex_algorithm=kex_algorithm)
    try:
        session_loop(connection, events, username, state)
    finally:
        state.files.close()


def session_loop(connection, events, username, state):
    if connection.secure:
        state.request(connection, MessageType.LOGIN, username=username, password=getpass("Şifre: "))
    else:
        state.request(connection, MessageType.REGISTER, client_id=username)
    threading.Thread(target=read_keyboard, args=(events,), daemon=True).start()
    while True:
        state.files.expire()
        try:
            event, data = events.get(timeout=0.25)
        except Empty:
            continue
        if event == "pdf":
            print(data)
            continue
        if event == "disconnect":
            print(f"[HATA] Sunucu bağlantısı kesildi. {data}")
            return
        if event == "input":
            if data.strip() == "/exit":
                return
            if state.username:
                handle_line(data, state, connection)
            else:
                print("Giriş onayı bekleniyor.")
            continue

        registered = bool(state.username)
        message = state.handle_packet(*data)
        if message:
            print(message)
        if not registered and state.username:
            print(HELP)
            if state.server_mode == "secure" and state.aes_key is None:
                state.start_key_exchange(connection, state.kex_algorithm)
                print(f"[GÜVENLİ MOD] {state.kex_algorithm} ile anahtar dağıtımı başlatılıyor...")
            state.request(connection, MessageType.LIST_CLIENTS)
        elif not state.username and not state.pending:
            return


def main():
    print("=" * 35, "     GÜVENLİ / GÜVENSİZ MESAJLAŞMA", "=" * 35, sep="\n")
    events = Queue()
    try:
        host = input("Sunucu IP [127.0.0.1]: ").strip() or "127.0.0.1"
        port = read_port()
        username = input("Kullanıcı adı: ").strip()
        while username in ("", "auto", "other"):
            username = input("Geçerli bir kullanıcı adı gir: ").strip()
        kex_algorithm = read_kex_algorithm()
        demo = input("Güvensiz demo için DEMO yazın [güvenli]: ").strip() == "DEMO"
        connection = Connection(host, port, events, secure=not demo)
        try:
            print("[BAŞARILI] Sunucuya bağlanıldı.")
            run_session(connection, events, username, kex_algorithm=kex_algorithm)
        finally:
            connection.close()
    except (KeyboardInterrupt, EOFError):
        print("\nÇıkış yapıldı.")
    except ValueError as exc:
        print(f"[HATA] {exc}")
    except OSError as exc:
        print(f"[HATA] Bağlantı veya veri aktarımı başarısız. IP ve portu kontrol et. {exc}")


if __name__ == "__main__":
    main()
