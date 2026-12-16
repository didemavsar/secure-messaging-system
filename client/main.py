import threading
from queue import Empty, Queue

from server.protocol import MessageType
from .connection import Connection
from .message_handler import MessageHandler, chat_line


HELP = """/list     Çevrim içi kullanıcıları yenile
/to Ayse  Alıcı seç veya değiştir
/pdf yol  Seçili alıcıya PDF gönder (örnek: /pdf "ders notu.pdf")
/help     Komutları göster
/exit     Çık
Alıcı seçtikten sonra mesajını yazıp Enter'a bas."""


def read_port():
    while True:
        value = input("Port [5555]: ").strip() or "5555"
        if value.isdecimal() and len(value) <= 5 and 1 <= int(value) <= 65535:
            return int(value)
        print("[HATA] 1 ile 65535 arasında bir port gir.")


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
        else:
            print(state.files.send(connection, state.target, path))
    elif command.startswith("/"):
        print("[HATA] Bilinmeyen komut. Komutlar için /help yaz.")
    elif not command:
        print("[HATA] Boş mesaj gönderilemez.")
    elif not state.target:
        print("Önce /to kullanıcı_adı ile bir alıcı seç.")
    else:
        state.request(connection, MessageType.TEXT, line.encode("utf-8"),
                      mode="INSECURE", target=state.target)
        print(chat_line(state.username, line))


def run_session(connection, events, username):
    """Klavye ve ağ olaylarını sırayla işleyerek tek bir oturum durumu tut."""
    state = MessageHandler()
    try:
        session_loop(connection, events, username, state)
    finally:
        state.files.close()


def session_loop(connection, events, username, state):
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
            elif state.pending:
                print("Kullanıcı adı onayı bekleniyor.")
            elif data.strip() in ("", "auto", "other"):
                print("Geçerli bir kullanıcı adı gir:")
            else:
                state.request(connection, MessageType.REGISTER, client_id=data.strip())
            continue

        registered = bool(state.username)
        message = state.handle_packet(*data)
        if message:
            print(message)
        if not registered and state.username:
            print(HELP)
            state.request(connection, MessageType.LIST_CLIENTS)
        elif not state.username and not state.pending:
            print("Yeni kullanıcı adı:")


def main():
    print("=" * 35, "     GÜVENSİZ MESAJLAŞMA", "=" * 35, sep="\n")
    events = Queue()
    try:
        host = input("Sunucu IP [127.0.0.1]: ").strip() or "127.0.0.1"
        port = read_port()
        username = input("Kullanıcı adı: ").strip()
        while username in ("", "auto", "other"):
            username = input("Geçerli bir kullanıcı adı gir: ").strip()
        connection = Connection(host, port, events)
        try:
            print("[BAŞARILI] Sunucuya bağlanıldı.")
            run_session(connection, events, username)
        finally:
            connection.close()
    except (KeyboardInterrupt, EOFError):
        print("\nÇıkış yapıldı.")
    except (OSError, UnicodeError) as exc:
        print(f"[HATA] Bağlantı veya veri aktarımı başarısız. IP ve portu kontrol et. {exc}")


if __name__ == "__main__":
    main()
