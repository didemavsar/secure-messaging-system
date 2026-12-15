from datetime import datetime

from server.protocol import MessageType


def chat_line(sender, text):
    return f"[{datetime.now():%H:%M}] {sender}: {text}"


class MessageHandler:
    def __init__(self):
        self.username = None
        self.target = None
        self.pending = {}

    def request(self, connection, action, payload=b"", **fields):
        """Yanıt geldiğinde kimliği, işlemi ve hedefi karşılaştırmak için sakla."""
        msg_id = connection.send(action, payload, **fields)
        self.pending[msg_id] = (action, fields)

    def handle(self, header, payload):
        """Gelen paketi işle ve arayüzde gösterilecek metni döndür."""
        kind = header["type"]
        if kind == MessageType.TEXT:
            return chat_line(header["sender"], payload.decode("utf-8"))
        if kind not in (MessageType.ACK, MessageType.ERROR):
            return "[BİLGİ] Yalnızca metin mesajları destekleniyor."

        msg_id = header.get("msg_id")
        if kind == MessageType.ERROR:
            request = self.pending.pop(msg_id, None)
            if header.get("code") == "NO_TARGET_CLIENT" and request:
                target = request[1].get("target")
                if self.target == target:
                    self.target = None
                return f"[HATA] {target} çevrim dışı. Listeyi /list ile yenile."
            return "[HATA] " + header.get("detail", "Sunucu isteği reddetti.")

        request = self.pending.get(msg_id)
        if not request or header.get("action") != request[0] or header.get("status") != "OK":
            return "[HATA] Sunucu onayı istekle eşleşmedi."

        action, fields = self.pending.pop(msg_id)
        if action == MessageType.REGISTER:
            if header.get("client_id") != fields["client_id"]:
                return "[HATA] Kullanıcı adı doğrulanamadı."
            self.username = fields["client_id"]
            return "[BAŞARILI] Kullanıcı adı kabul edildi."

        if action == MessageType.LIST_CLIENTS:
            users = [u for u in header["connected_clients"] if u != self.username]
            if not users:
                return "Başka kullanıcı yok. Yenilemek için /list yaz."
            rows = [f"{i}. {user}" for i, user in enumerate(users, 1)]
            return "Çevrim içi kullanıcılar:\n" + "\n".join(rows)

        target = fields["target"]
        if header.get("relayed_to") == [target]:
            return f"[ACK] Mesaj {target} kullanıcısına yönlendirildi."
        return "[HATA] Mesajın hedefe yönlendirildiği doğrulanamadı."
