from datetime import datetime

from crypto.key_exchange import (
    SUPPORTED_KEX_ALGORITHMS,
    decrypt_frame_payload,
    process_key_exchange_challenge,
)
from server.protocol import KeyExchangeAlgorithm, MessageType
from server.security import SecurityError
from crypto.signatures import verify
from .file_manager import FileManager
from .direct import addressed_to


def chat_line(sender, text):
    return f"[{datetime.now():%H:%M}] {sender}: {text}"


class MessageHandler:
    def __init__(self, kex_algorithm=KeyExchangeAlgorithm.ECDH):
        self.username = None
        self.target = None
        self.pending = {}
        self.files = FileManager()
        self.server_mode = "insecure"
        self.kex_algorithm = kex_algorithm
        self.aes_key = None
        self.kex_metrics = None
        self._pending_kex = {}
        self._connection = None

    def request(self, connection, action, payload=b"", **fields):
        """Yanıt geldiğinde kimliği, işlemi ve hedefi karşılaştırmak için sakla."""
        self._connection = connection
        msg_id = connection.send(action, payload, **fields)
        fields.pop("password", None)
        fields.pop("aes_key", None)
        self.pending[msg_id] = (action, fields)
        return msg_id

    def start_key_exchange(self, connection, algorithm=None):
        """Seçilen yöntemle (ECDH, DH-2048, RSA-2048, ML-KEM-768) anahtar dağıtımını başlatır."""
        algo = algorithm or self.kex_algorithm
        if algo not in SUPPORTED_KEX_ALGORITHMS:
            raise ValueError(f"Desteklenmeyen anahtar dağıtım yöntemi: {algo}")
        self.kex_algorithm = algo
        return self.request(connection, MessageType.KEY_EXCHANGE_INIT, algorithm=algo)

    def send_text(self, connection, target, text):
        """Sunucu moduna göre düz metin veya AES-128-GCM şifreli metin gönderir."""
        data = text.encode("utf-8")
        if self.server_mode == "secure":
            if self.aes_key is None:
                raise ValueError("Önce anahtar dağıtımı tamamlanmalıdır.")
            return self.request(connection, MessageType.TEXT, data, aes_key=self.aes_key, target=target)
        return self.request(connection, MessageType.TEXT, data, mode="INSECURE", target=target)

    def handle_packet(self, header, payload):
        """Ağdan gelen içerikleri yalnızca kayıtlı alıcıya teslim et."""
        if not self.username and header["type"] not in (MessageType.ACK, MessageType.ERROR):
            return None
        return self.handle(header, payload)

    def handle(self, header, payload):
        """Gelen paketi işle ve arayüzde gösterilecek metni döndür."""
        kind = header["type"]
        if kind == MessageType.TEXT:
            # Kayıtlı oturum dışında eski, adressiz metinler de biçimlendirilebilir.
            if self.username is not None or "target" in header or "group_id" in header:
                if not addressed_to(header, self.username):
                    return None
            if self.server_mode == "secure" or header.get("mode") == "SECURE":
                if self.aes_key is None:
                    return "[HATA] Şifreli mesaj için AES anahtarı hazır değil."
                try:
                    payload = decrypt_frame_payload(self.aes_key, header, payload)
                    verify(header, payload)
                except ValueError as exc:
                    return f"[HATA] {exc}"
                except SecurityError as exc:
                    return f"[HATA] {exc.detail}"
            return chat_line(header["sender"], payload.decode("utf-8", "replace"))
        if kind in (MessageType.FILE_START, MessageType.FILE_CHUNK, MessageType.FILE_END):
            if not addressed_to(header, self.username):
                return None
            return self.files.receive(header, payload)
        if kind in (MessageType.ACK, MessageType.ERROR) and self.files.matches(header):
            return self.files.reply(header)
        if kind == MessageType.KEY_EXCHANGE_CHALLENGE:
            return self._handle_kex_challenge(header)
        if kind not in (MessageType.ACK, MessageType.ERROR):
            return "[BİLGİ] Desteklenmeyen paket."

        msg_id = header.get("msg_id")
        if kind == MessageType.ERROR:
            self._pending_kex.pop(msg_id, None)
            request = self.pending.pop(msg_id, None)
            if header.get("code") == "NO_TARGET_CLIENT" and request:
                target = request[1].get("target")
                if self.target == target:
                    self.target = None
                return f"[HATA] {target} çevrim dışı. Listeyi /list ile yenile."
            return "[HATA] " + header.get("detail", "Sunucu isteği reddetti.")

        request = self.pending.get(msg_id)
        ack_action = header.get("action")
        valid_kex_ack = (
            ack_action == "KEY_EXCHANGE"
            and request is not None
            and request[0] == MessageType.KEY_EXCHANGE_FINISH
        )
        if not request or (ack_action != request[0] and not valid_kex_ack) or header.get("status") != "OK":
            return "[HATA] Sunucu onayı istekle eşleşmedi."

        action, fields = self.pending.pop(msg_id)
        if action in (MessageType.REGISTER, MessageType.LOGIN):
            if header.get("client_id", "").casefold() != fields.get("username", fields.get("client_id", "")).casefold():
                return "[HATA] Kullanıcı adı doğrulanamadı."
            self.username = header["client_id"]
            self.server_mode = header.get("mode", "insecure")
            return "[BAŞARILI] Kullanıcı adı kabul edildi."

        if action == MessageType.KEY_EXCHANGE_FINISH:
            kex_info = self._pending_kex.pop(msg_id, None)
            if not kex_info:
                return "[HATA] Anahtar değişimi oturumu bulunamadı."
            algo, aes_key = kex_info
            self.aes_key = aes_key
            self.files.aes_key = aes_key
            self.kex_algorithm = header.get("algorithm", algo)
            self.kex_metrics = {
                "algorithm": self.kex_algorithm,
                "keygen_ms": header.get("keygen_ms"),
                "exchange_ms": header.get("exchange_ms"),
                "packet_bytes": header.get("packet_bytes"),
                "key_fingerprint": header.get("key_fingerprint"),
            }
            return (
                f"[GÜVENLİ MOD] {self.kex_algorithm} ile anahtar dağıtımı tamamlandı "
                f"(keygen={self.kex_metrics['keygen_ms']} ms, "
                f"değişim={self.kex_metrics['exchange_ms']} ms, "
                f"paket={self.kex_metrics['packet_bytes']} B)."
            )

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

    def _handle_kex_challenge(self, header):
        msg_id = header.get("msg_id")
        request = self.pending.get(msg_id)
        if not request or request[0] != MessageType.KEY_EXCHANGE_INIT:
            return "[HATA] Beklenmeyen anahtar değişimi yanıtı."
        self.pending.pop(msg_id, None)
        algo = request[1].get("algorithm", self.kex_algorithm)
        try:
            aes_key, finish_fields = process_key_exchange_challenge(header, algorithm=algo)
        except SecurityError as exc:
            return f"[HATA] {exc.detail}"

        if self._connection is None:
            return "[HATA] Anahtar değişimi için aktif bağlantı bulunamadı."
        self._pending_kex[msg_id] = (algo, aes_key)
        self.request(self._connection, MessageType.KEY_EXCHANGE_FINISH, msg_id=msg_id, **finish_fields)
        return None
