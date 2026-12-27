from dataclasses import dataclass, field
import json
import logging
import socket
import threading
import time
from server.tls import server_context
from crypto.signatures import pdf_summary, verify
from typing import Any

from server.config import ServerConfig
from server.groups import GroupError, GroupManager
from server.protocol import (
    MessageType,
    ProtocolError,
    encode_frame,
    make_ack,
    make_error,
    read_frame,
    send_frame,
)
from server.security import (
    PendingKeyExchange,
    SecurityError,
    decrypt_frame_payload,
    encrypt_frame_payload,
    finish_server_key_exchange,
    start_server_key_exchange,
)
from server.message_store import MessageStore
from server.storage import FileStorageManager
from server.users import UserRegistrationError, UserRegistry


logger = logging.getLogger("secure_messaging_server")


@dataclass
class ClientSession:
    client_id: str
    sock: socket.socket
    addr: tuple[str, int]
    send_lock: threading.Lock = field(default_factory=threading.Lock)
    aes_key: bytes | None = None
    kex_algorithm: str | None = None
    pending_kex: PendingKeyExchange | None = None
    registered: bool = False
    kex_metrics: dict[str, Any] | None = None


def _file_context(header, is_group):
    """Parçaların aynı kimliğe, dosyaya ve alıcıya ait olmasını sağlar."""
    return (is_group, header.get("msg_id"), header.get("filename"),
            header.get("target"), header.get("group_id"))


# TLS el sıkışması 0x16 ile başlar. Protokol başlığı JSON olduğu için "{" ile başlar.
TLS_HANDSHAKE = 0x16


class RelayServer:
    def __init__(self, config: ServerConfig | None = None, demo: "RelayServer | None" = None) -> None:
        """demo verilirse aynı portta TLS'siz bağlantılar bu güvensiz sunucuya devredilir."""
        self.config = config or ServerConfig()
        self.demo = demo
        if demo is not None and (not self.is_secure or demo.is_secure):
            raise ValueError("Demo yalnız güvenli sunucuya güvensiz sunucu olarak eklenebilir.")
        self.storage = FileStorageManager(self.config.received_dir)
        users_path = self.config.users_file or (self.config.received_dir.parent / "users.json")
        self.users = UserRegistry(users_path if self.is_secure else None)
        self._tls = server_context() if self.is_secure else None
        self._attempts = {}
        self._attempt_lock = threading.Lock()
        self.groups = GroupManager()
        self.messages = MessageStore(self.config.db_path if self.is_secure else None, limit=self.config.history_limit)
        # Hazır olma denetimi ile kaydı, geçmiş okumasıyla aynı sırada tutar.
        # Böylece çevrim dışı saklanan bir mesaj ne kaybolur ne de iki kez beklemede kalır.
        self._delivery_lock = threading.Lock()
        self._clients: dict[str, ClientSession] = {}
        self._clients_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._anon_counter = 0

    @property
    def is_secure(self) -> bool:
        return self.config.mode == "secure"

    @property
    def mode_label(self) -> str:
        if self.demo is not None:
            return "GÜVENLİ + GÜVENSİZ DEMO"
        return "GÜVENLİ MOD" if self.is_secure else "GÜVENSİZ MOD"

    @property
    def port(self) -> int:
        if self._server_sock is not None:
            return int(self._server_sock.getsockname()[1])
        return self.config.port

    def start(self) -> None:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        sock.bind((self.config.host, self.config.port))
        sock.listen(16)
        sock.settimeout(0.5)
        self._server_sock = sock
        self._stop_event.clear()

        accept_thread = threading.Thread(
            target=self._accept_loop,
            name="accept-loop",
            daemon=True,
        )
        accept_thread.start()
        self._threads.append(accept_thread)
        logger.info(
            "[%s] Sunucu dinlemede -> %s:%s (kayıt klasörü: %s)",
            self.mode_label,
            self.config.host,
            self.port,
            self.config.received_dir,
        )

        address = sock.getsockname()[0]
        if address.startswith("127."):
            logger.warning("Yalnızca bu bilgisayardan erişilebilir. Yerel ağ için --host 0.0.0.0 kullanın.")
        elif address == "0.0.0.0":
            try:
                # UDP ile veri göndermeden işletim sisteminin seçtiği adresi öğren.
                with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as route:
                    route.connect(("192.0.2.1", 80))
                    address = route.getsockname()[0]
                logger.info("Önerilen sunucu adresi: %s | Port: %s", address, self.port)
            except OSError:
                logger.info("İstemcide sunucunun Wi-Fi veya Ethernet IPv4 adresini kullanın.")
            logger.info("VPN veya sanal ağ varsa adresi Wi-Fi/Ethernet IPv4 ile karşılaştırın.")

    def serve_forever(self) -> None:
        self.start()
        try:
            while not self._stop_event.is_set():
                self._stop_event.wait(0.5)
        except KeyboardInterrupt:
            logger.info("Sunucu kapatılıyor...")
        finally:
            self.stop()

    def stop(self) -> None:
        self._stop_event.set()
        if self._server_sock is not None:
            try:
                self._server_sock.close()
            except OSError:
                pass
            self._server_sock = None

        with self._clients_lock:
            sessions = list(self._clients.values())
            self._clients.clear()

        for session in sessions:
            self.storage.abort_sender_transfers(session.client_id)
            try:
                session.sock.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                session.sock.close()
            except OSError:
                pass

        self.messages.close()
        if self.demo is not None:
            self.demo.stop()

    def connected_client_ids(self) -> list[str]:
        with self._clients_lock:
            return sorted(self._clients.keys())

    def _get_session(self, client_id: str) -> ClientSession | None:
        with self._clients_lock:
            return self._clients.get(client_id)

    def _accept_loop(self) -> None:
        assert self._server_sock is not None
        while not self._stop_event.is_set():
            try:
                client_sock, addr = self._server_sock.accept()
            except TimeoutError:
                continue
            except OSError:
                break

            client_sock.settimeout(None)
            thread = threading.Thread(
                target=self._handle_client,
                args=(client_sock, addr),
                daemon=True,
            )
            thread.start()
            self._threads.append(thread)

    def _next_anon_id(self) -> str:
        with self._clients_lock:
            self._anon_counter += 1
            return f"client_{self._anon_counter}"

    def _register_session(self, session: ClientSession, new_id: str) -> str:
        clean_id = new_id.strip()
        if not clean_id:
            raise ProtocolError("İstemci kimliği boş olamaz.")

        with self._clients_lock:
            if self._stop_event.is_set():
                raise ProtocolError("Sunucu kapatılıyor.")
            existing = self._clients.get(clean_id)
            if existing is not None and existing is not session:
                raise ProtocolError(f"Bu istemci kimliği zaten kullanımda: {clean_id}")
            self.messages.add_user(clean_id)
            session.client_id = clean_id
            session.registered = True
            self._clients[clean_id] = session
        return clean_id

    def _unregister_session(self, session: ClientSession) -> None:
        with self._clients_lock:
            if self._clients.get(session.client_id) is session:
                self.storage.abort_sender_transfers(session.client_id)
                del self._clients[session.client_id]
                session.registered = False

    def _resolve_targets(
        self,
        sender_id: str,
        target: str | None,
    ) -> list[ClientSession]:
        with self._clients_lock:
            if target and target not in {"auto", "other"}:
                dest = self._clients.get(target)
                return [dest] if dest is not None else []
            return [
                sess
                for cid, sess in self._clients.items()
                if cid != sender_id
            ]

    def _send_error(
        self,
        session: ClientSession,
        code: str,
        detail: str,
        msg_id: str | None = None,
    ) -> None:
        try:
            send_frame(
                session.sock,
                session.send_lock,
                make_error(code=code, detail=detail, msg_id=msg_id),
            )
        except OSError:
            pass

    def _prepare_outgoing_payload(
        self,
        dest: ClientSession,
        base_header: dict[str, Any],
        plaintext_payload: bytes,
    ) -> tuple[dict[str, Any], bytes]:
        out_header = dict(base_header)
        if not self.is_secure:
            out_header["mode"] = "INSECURE"
            return out_header, plaintext_payload

        assert dest.aes_key is not None
        return encrypt_frame_payload(dest.aes_key, out_header, plaintext_payload, from_server=True)

    def _relay_to_targets(
        self,
        targets: list[ClientSession],
        header: dict[str, Any],
        plaintext_payload: bytes,
        encrypt_payload: bool = False,
    ) -> list[str]:
        relayed_to: list[str] = []
        for dest in targets:
            if encrypt_payload:
                out_header, out_payload = self._prepare_outgoing_payload(
                    dest,
                    header,
                    plaintext_payload,
                )
            else:
                out_header = dict(header)
                out_header["mode"] = "SECURE" if self.is_secure else "INSECURE"
                out_payload = plaintext_payload
            send_frame(dest.sock, dest.send_lock, out_header, out_payload)
            relayed_to.append(dest.client_id)
        return relayed_to

    def _decode_incoming_payload(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
    ) -> bytes | None:
        msg_id = header.get("msg_id")
        if not self.is_secure:
            return payload

        if session.aes_key is None:
            self._send_error(
                session,
                "KEY_EXCHANGE_REQUIRED",
                "Güvenli modda veri göndermeden önce anahtar değişimi yapmalısınız.",
                msg_id=msg_id,
            )
            return None

        try:
            plaintext = decrypt_frame_payload(session.aes_key, header, payload, from_server=False)
            # İstemcinin bildirdiği kimliğe veya paketteki açık anahtara güvenme.
            header["sender"] = session.client_id
            header["signing_key"] = self.users.signing_key(session.client_id)
            try:
                verify(header, plaintext)
            except ValueError as exc:
                raise SecurityError("INVALID_SIGNATURE", str(exc)) from exc
            return plaintext
        except SecurityError as exc:
            if header["type"] in (MessageType.FILE_CHUNK, MessageType.GROUP_FILE_CHUNK,
                                  MessageType.FILE_END, MessageType.GROUP_FILE_END):
                self.storage.abort_transfer(self._transfer_key(session, header))
            self._send_error(session, exc.code, exc.detail, msg_id=msg_id)
            return None

    def _ensure_targets_ready(
        self,
        session: ClientSession,
        targets: list[ClientSession],
        msg_id: str | None,
    ) -> bool:
        if not self.is_secure:
            return True
        missing_kex = [t.client_id for t in targets if t.aes_key is None]
        if missing_kex:
            self._send_error(
                session,
                "TARGET_KEY_EXCHANGE_REQUIRED",
                f"Hedef istemci henüz anahtar değişimini tamamlamadı: {', '.join(missing_kex)}",
                msg_id=msg_id,
            )
            return False
        return True

    def _handle_client(self, client_sock: socket.socket, addr: tuple[str, int]) -> None:
        client_sock.settimeout(15)
        if self.demo is not None:
            # Modu istemci seçer: TLS ile gelen güvenli, düz gelen demo oturumudur.
            try:
                first = client_sock.recv(1, socket.MSG_PEEK)
            except OSError:
                first = b""
            if not first:
                client_sock.close()
                return
            if first[0] != TLS_HANDSHAKE:
                self.demo._handle_client(client_sock, addr)
                return
        if self._tls:
            try:
                client_sock = self._tls.wrap_socket(client_sock, server_side=True)
            except OSError:
                client_sock.close()
                return
        session = ClientSession(self._next_anon_id(), client_sock, addr)
        try:
            while not self._stop_event.is_set():
                header, payload = read_frame(
                    client_sock,
                    max_header_bytes=self.config.max_header_bytes,
                    max_payload_bytes=self.config.max_payload_bytes if session.registered else 4096,
                )
                if header["type"] == MessageType.LOGOUT:
                    self._unregister_session(session)
                    send_frame(session.sock, session.send_lock, make_ack(MessageType.LOGOUT, msg_id=header.get("msg_id")))
                    break
                self._dispatch_frame(session, header, payload)
                del header, payload
                if session.registered:
                    client_sock.settimeout(None)
        except (EOFError, OSError, UnicodeError):
            pass
        except ProtocolError:
            self._send_error(session, "PROTOCOL_ERROR", "Geçersiz paket.")
        finally:
            self._unregister_session(session)
            try:
                client_sock.close()
            except OSError:
                pass

    def _dispatch_frame(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
    ) -> None:
        msg_type = header["type"]
        msg_id = header.get("msg_id")

        if msg_type in (MessageType.SIGN_UP, MessageType.REGISTER, MessageType.LOGIN):
            try:
                self._authenticate(session, header)
            except UserRegistrationError as exc:
                self._send_error(session, exc.code, exc.detail, msg_id=msg_id)
            except ProtocolError:
                self._send_error(session, "REGISTER_FAILED", "Bu kullanıcı zaten bağlı.", msg_id=msg_id)
            return
        if not session.registered:
            self._send_error(session, "LOGIN_REQUIRED", "Önce giriş yapın.", msg_id=msg_id)
            return

        if msg_type == MessageType.PING:
            send_frame(
                session.sock,
                session.send_lock,
                make_ack(MessageType.PING, msg_id=msg_id, client_id=session.client_id),
            )
            return

        if msg_type == MessageType.LIST_CLIENTS:
            send_frame(
                session.sock,
                session.send_lock,
                make_ack(
                    MessageType.LIST_CLIENTS,
                    msg_id=msg_id,
                    connected_clients=self.connected_client_ids(),
                ),
            )
            return

        if msg_type == MessageType.HISTORY:
            self._handle_history(session, header)
            return

        if msg_type == MessageType.KEY_EXCHANGE_INIT:
            self._handle_kex_init(session, header)
            return

        if msg_type == MessageType.KEY_EXCHANGE_FINISH:
            self._handle_kex_finish(session, header, payload)
            return

        if msg_type == MessageType.CREATE_GROUP:
            self._handle_create_group(session, header)
            return

        if msg_type == MessageType.SET_ADMIN:
            member = str(header.get("member_id") or "")
            mid = header.get("msg_id")
            try:
                group = self.groups.set_admin(str(header.get("group_id") or ""),
                                              session.client_id, member, header.get("enabled"))
            except GroupError as exc:
                self._send_error(session, exc.code, exc.detail, msg_id=mid)
                return
            send_frame(session.sock, session.send_lock,
                       make_ack(msg_type, msg_id=mid, **group.to_dict()))
            self._notify_group(session, group, "ROLE_CHANGED", member)
            return

        if msg_type == MessageType.ADD_MEMBER:
            self._handle_add_member(session, header)
            return

        if msg_type == MessageType.LIST_GROUPS:
            send_frame(
                session.sock,
                session.send_lock,
                make_ack(
                    MessageType.LIST_GROUPS,
                    msg_id=msg_id,
                    groups=self.groups.list_groups_for_user(session.client_id),
                ),
            )
            return

        if msg_type == MessageType.TEXT:
            self._handle_text(session, header, payload, is_group=False)
            return

        if msg_type == MessageType.GROUP_TEXT:
            self._handle_text(session, header, payload, is_group=True)
            return

        # Başlangıç ve bitiş de boş gövdeli, etiketli veri paketleridir.
        if self.is_secure and msg_type in (
            MessageType.FILE_START, MessageType.GROUP_FILE_START,
            MessageType.FILE_END, MessageType.GROUP_FILE_END,
        ):
            body = self._decode_incoming_payload(session, header, payload)
            if body is None:
                return
            if body:
                self.storage.abort_transfer(self._transfer_key(session, header))
                self._send_error(session, "INVALID_FILE", "Boş gövde gerekli.", msg_id=msg_id)
                return
            if not (isinstance(msg_id, str) and msg_id and type(header.get("total_size")) is int):
                self._send_error(session, "INVALID_FILE", "Kimlik ve boyut gerekli.", msg_id=msg_id)
                return

        if msg_type == MessageType.FILE_START:
            self._handle_file_start(session, header, is_group=False)
            return

        if msg_type == MessageType.GROUP_FILE_START:
            self._handle_file_start(session, header, is_group=True)
            return

        if msg_type == MessageType.FILE_CHUNK:
            self._handle_file_chunk(session, header, payload, is_group=False)
            return

        if msg_type == MessageType.GROUP_FILE_CHUNK:
            self._handle_file_chunk(session, header, payload, is_group=True)
            return

        if msg_type == MessageType.FILE_END:
            self._handle_file_end(session, header, is_group=False)
            return

        if msg_type == MessageType.GROUP_FILE_END:
            self._handle_file_end(session, header, is_group=True)
            return

        if msg_type == MessageType.PDF:
            self._handle_single_pdf(session, header, payload, is_group=False)
            return

        if msg_type == MessageType.GROUP_PDF:
            self._handle_single_pdf(session, header, payload, is_group=True)
            return

        self._send_error(
            session,
            "UNSUPPORTED_TYPE",
            f"Desteklenmeyen mesaj tipi: {msg_type}",
            msg_id=msg_id,
        )

    def _login(self, ip, username, password):
        # Eşzamanlı istekler de doğrulama başlamadan önce kotadan düşer.
        now = time.monotonic()
        with self._attempt_lock:
            self._attempts = {k: v for k, v in self._attempts.items() if v[-1] > now - 60}
            attempts = [t for t in self._attempts.get(ip, []) if t > now - 60]
            if len(attempts) >= 5:
                raise UserRegistrationError("RATE_LIMIT", "Çok fazla deneme. Bir dakika sonra tekrar deneyin.")
            self._attempts[ip] = attempts + [now]
        name = self.users.authenticate(username, password)
        if not name:
            raise UserRegistrationError("INVALID_LOGIN", "Kullanıcı adı veya şifre hatalı")
        with self._attempt_lock:
            attempts = self._attempts.get(ip, [])
            if now in attempts:
                attempts.remove(now)
            if not attempts:
                self._attempts.pop(ip, None)
        return name

    def _authenticate(self, session, header):
        action, mid = header["type"], header.get("msg_id")
        if session.registered:
            raise UserRegistrationError("ALREADY_LOGGED_IN", "Oturum zaten açık.")
        username, password = header.get("username"), header.get("password")
        key = header.get("signing_key")
        if self.is_secure and key is not None:
            if not isinstance(key, str) or len(key) != 64 or any(c not in "0123456789abcdef" for c in key):
                raise UserRegistrationError("INVALID_KEY", "Geçersiz Ed25519 açık anahtarı.")
        if not self.is_secure:
            if action != MessageType.REGISTER or {"password", "confirm", "username"}.intersection(header):
                raise UserRegistrationError("DEMO_ONLY", "Demoda hesap işlemleri kapalı.")
            name = header.get("client_id")
            if not isinstance(name, str) or name.strip().casefold() in ("", "auto", "other"):
                raise UserRegistrationError("INVALID_USERNAME", "Geçersiz demo adı.")
        elif action == MessageType.LOGIN:
            name = self._login(session.addr[0], username, password)
            if key is not None or self.users.signing_key(name) is not None:
                self.users.bind_signing_key(name, key)
        else:
            if password != header.get("confirm"):
                raise UserRegistrationError("PASSWORD_MISMATCH", "Şifreler eşleşmiyor.")
            record = self.users.register_user(username, password, key)
            send_frame(session.sock, session.send_lock, make_ack(action, msg_id=mid, **record))
            return

        cid = self._register_session(session, name)
        send_frame(session.sock, session.send_lock, make_ack(
            action, msg_id=mid, client_id=cid, mode=self.config.mode,
            connected_clients=self.connected_client_ids()))

    def _handle_kex_init(self, session: ClientSession, header: dict[str, Any]) -> None:
        msg_id = header.get("msg_id")
        algorithm = str(header.get("algorithm") or "")
        try:
            pending = start_server_key_exchange(algorithm)
        except SecurityError as exc:
            self._send_error(session, exc.code, exc.detail, msg_id=msg_id)
            return

        challenge_header: dict[str, Any] = {
            "type": MessageType.KEY_EXCHANGE_CHALLENGE,
            "keygen_ms": pending.keygen_ms,
            **pending.challenge_fields,
        }
        if msg_id is not None:
            challenge_header["msg_id"] = msg_id

        challenge_bytes = encode_frame(challenge_header)
        pending.challenge_bytes = len(challenge_bytes)
        session.pending_kex = pending
        with session.send_lock:
            session.sock.sendall(challenge_bytes)

    def _handle_kex_finish(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
    ) -> None:
        msg_id = header.get("msg_id")
        if session.pending_kex is None:
            self._send_error(
                session,
                "NO_ACTIVE_KEX",
                "Önce KEY_EXCHANGE_INIT gönderilmelidir.",
                msg_id=msg_id,
            )
            return

        finish_bytes = len(encode_frame(header, payload))
        try:
            aes_key, metrics = finish_server_key_exchange(
                session.pending_kex,
                header,
                finish_bytes,
            )
        except SecurityError as exc:
            session.pending_kex = None
            self._send_error(session, exc.code, exc.detail, msg_id=msg_id)
            return

        session.aes_key = aes_key
        session.kex_algorithm = str(metrics["algorithm"])
        session.kex_metrics = metrics
        session.pending_kex = None
        if self.is_secure and session.registered:
            logger.info(
                "Anahtar değişimi | kullanıcı=%s | algoritma=%s | "
                "anahtar üretimi=%.3f ms | değişim=%.3f ms | paket=%d bayt",
                session.client_id, metrics["algorithm"], metrics["keygen_ms"],
                metrics["exchange_ms"], metrics["packet_bytes"],
            )
        send_frame(
            session.sock,
            session.send_lock,
            make_ack("KEY_EXCHANGE", msg_id=msg_id, **metrics),
        )

    def _handle_create_group(self, session: ClientSession, header: dict[str, Any]) -> None:
        msg_id = header.get("msg_id")
        group_name = str(header.get("group_name") or "")
        try:
            group = self.groups.create_group(group_name, session.client_id)
        except GroupError as exc:
            self._send_error(session, exc.code, exc.detail, msg_id=msg_id)
            return

        send_frame(
            session.sock,
            session.send_lock,
            make_ack(MessageType.CREATE_GROUP, msg_id=msg_id, **group.to_dict()),
        )

    def _handle_add_member(self, session: ClientSession, header: dict[str, Any]) -> None:
        msg_id = header.get("msg_id")
        group_id = str(header.get("group_id") or "")
        member_id = str(header.get("member_id") or header.get("username") or "").strip()

        member_session = self._get_session(member_id) if member_id else None
        if member_session is None:
            self._send_error(
                session,
                "USER_NOT_FOUND",
                f"Eklenecek kullanıcı bağlı değil veya bulunamadı: {member_id}",
                msg_id=msg_id,
            )
            return

        try:
            group = self.groups.add_member(group_id, session.client_id, member_id)
        except GroupError as exc:
            self._send_error(session, exc.code, exc.detail, msg_id=msg_id)
            return

        send_frame(
            session.sock,
            session.send_lock,
            make_ack(
                MessageType.ADD_MEMBER,
                msg_id=msg_id,
                member_id=member_id,
                **group.to_dict(),
            ),
        )

        self._notify_group(session, group, "MEMBER_ADDED", member_id)

    def _notify_group(self, session, group, event, member_id):
        notify_header = {
            "type": MessageType.GROUP_NOTIFY,
            "event": event,
            ("added_by" if event == "MEMBER_ADDED" else "changed_by"): session.client_id,
            "member_id": member_id,
            **group.to_dict(),
        }
        for uid in group.members:
            if uid == session.client_id:
                continue
            target_sess = self._get_session(uid)
            if target_sess is not None:
                send_frame(target_sess.sock, target_sess.send_lock, notify_header)

    def _require_targets(
        self,
        session: ClientSession,
        header: dict[str, Any],
        is_group: bool,
    ) -> tuple[list[ClientSession], str | None] | None:
        msg_id = header.get("msg_id")
        if is_group:
            group_id = str(header.get("group_id") or "")
            try:
                other_ids = self.groups.other_members(group_id, session.client_id)
            except GroupError as exc:
                self._send_error(session, exc.code, exc.detail, msg_id=msg_id)
                return None

            targets = [s for uid in other_ids if (s := self._get_session(uid)) is not None]
            if not targets:
                self._send_error(
                    session,
                    "NO_TARGET_CLIENT",
                    f"Grupta mesajı alacak başka çevrim içi üye yok: {group_id}",
                    msg_id=msg_id,
                )
                return None
            if not self._ensure_targets_ready(session, targets, msg_id):
                return None
            return targets, group_id

        target = header.get("target")
        targets = self._resolve_targets(session.client_id, target)
        if not targets:
            detail = (
                f"Hedef istemci bağlı değil: {target}"
                if target
                else "Mesajı iletecek başka bağlı istemci yok."
            )
            self._send_error(session, "NO_TARGET_CLIENT", detail, msg_id=msg_id)
            return None
        if not self._ensure_targets_ready(session, targets, msg_id):
            return None
        return targets, None

    def _handle_text(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
        is_group: bool,
    ) -> None:
        msg_id = header.get("msg_id")
        plaintext_bytes = self._decode_incoming_payload(session, header, payload)
        if plaintext_bytes is None:
            return

        try:
            text = plaintext_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            self._send_error(session, "INVALID_UTF8", f"Metin UTF-8 değil: {exc}", msg_id=msg_id)
            return

        stored_for: list[str] = []
        message_id: int | None = None
        if self._is_storable_text(session, header, is_group):
            resolved_stored = self._store_text(session, header, text, is_group)
            if resolved_stored is None:
                return
            targets, group_id, stored_for, message_id = resolved_stored
        else:
            resolved = self._require_targets(session, header, is_group=is_group)
            if resolved is None:
                return
            targets, group_id = resolved

        relay_header = dict(header)
        relay_header["sender"] = session.client_id
        if message_id is not None:
            relay_header["message_id"] = message_id
        relayed_to = self._relay_to_targets(
            targets,
            relay_header,
            plaintext_bytes,
            encrypt_payload=self.is_secure,
        )
        if (not is_group and session.registered and header.get("halka_pdf")
                and len(relayed_to) == 1 and header.get("target") == relayed_to[0]):
            self._save_pdf_offer(session.client_id, relayed_to[0], header, text)
        ack_extra: dict[str, Any] = {"relayed_to": relayed_to}
        if message_id is not None:
            ack_extra["message_id"] = message_id
            ack_extra["stored_for"] = stored_for
        if group_id is not None:
            ack_extra["group_id"] = group_id
        send_frame(
            session.sock,
            session.send_lock,
            make_ack(header["type"], msg_id=msg_id, **ack_extra),
        )

    def _save_pdf_offer(self, sender, peer, header, text):
        """Yalnız bildirim özetini sakla. Erişim kodu ve dosya parçaları geçmişe girmez."""
        packet = header
        if self.is_secure:
            try:
                packet = json.loads(text)
            except (ValueError, RecursionError):
                return
        if not isinstance(packet, dict) or packet.get("halka_pdf") != "offer":
            return
        name, size = packet.get("filename"), packet.get("total_size")
        if (not isinstance(name, str) or len(name) > 255 or not name.isprintable()
                or not name.lower().endswith(".pdf") or type(size) is not int or size <= 0):
            return
        summary = pdf_summary(packet)
        signature = packet.get("summary_signature") if self.is_secure else None
        if self.is_secure:
            fields = dict(type=MessageType.TEXT, sender=sender, target=peer, msg_id=header.get("msg_id"),
                          signing_key=header["signing_key"], signature=signature)
            try:
                verify(fields, summary.encode())
            except ValueError:
                return
        copies = {sender: (peer, True), peer: (sender, True)}
        with self._delivery_lock:
            self.messages.save(sender, summary, copies, msg_id=header.get("msg_id"), signature=signature)

    def _is_storable_text(self, session: ClientSession, header: dict[str, Any], is_group: bool) -> bool:
        """Veritabanına yalnız kayıtlı kullanıcıların gerçek sohbet mesajları yazılır.

        PDF denetim paketleri (halka_pdf) ve "auto"/"other" yayınları saklanmaz.
        """
        if not session.registered or "halka_pdf" in header:
            return False
        if is_group:
            return True
        target = header.get("target")
        return isinstance(target, str) and target.strip() not in {"", "auto", "other"}

    def _is_ready(self, dest: ClientSession | None) -> bool:
        return dest is not None and (not self.is_secure or dest.aes_key is not None)

    def _store_text(
        self,
        session: ClientSession,
        header: dict[str, Any],
        text: str,
        is_group: bool,
    ) -> tuple[list[ClientSession], str | None, list[str], int] | None:
        """Mesajı kaydeder. Hazır alıcıları ve çevrim dışı saklananları döndürür."""
        msg_id = header.get("msg_id")
        sender = session.client_id
        group_id: str | None = None
        if is_group:
            group_id = str(header.get("group_id") or "")
            try:
                recipients = self.groups.other_members(group_id, sender)
            except GroupError as exc:
                self._send_error(session, exc.code, exc.detail, msg_id=msg_id)
                return None
            chat_for = {uid: group_id for uid in recipients}
            own_chat = group_id
        else:
            target = str(header["target"]).strip()
            # Daha önce bağlanmış ya da "Üye Ol" ile kayıt olmuş kullanıcıya çevrim dışı mesaj saklanır.
            known = self.messages.is_known_user(target) or self.users.is_registered(target)
            if self._get_session(target) is None and not known:
                self._send_error(session, "NO_TARGET_CLIENT", f"Hedef istemci bulunamadı: {target}", msg_id=msg_id)
                return None
            recipients = [target]
            chat_for = {target: sender}
            own_chat = target

        with self._delivery_lock:
            ready: list[ClientSession] = []
            offline: list[str] = []
            for uid in recipients:
                dest = self._get_session(uid)
                if self._is_ready(dest):
                    ready.append(dest)
                else:
                    offline.append(uid)
            copies = {uid: (chat_for[uid], uid not in offline) for uid in recipients}
            copies.setdefault(sender, (own_chat, True))
            message_id = self.messages.save(sender, text, copies, is_group=is_group,
                                            msg_id=msg_id, signature=header.get("signature") if self.is_secure else None)
        return ready, group_id, offline, message_id

    def _handle_history(self, session: ClientSession, header: dict[str, Any]) -> None:
        msg_id = header.get("msg_id")
        if not session.registered:
            self._send_error(session, "REGISTER_REQUIRED", "Geçmiş için önce kayıt olun.", msg_id=msg_id)
            return
        if self.is_secure and session.aes_key is None:
            self._send_error(
                session,
                "KEY_EXCHANGE_REQUIRED",
                "Güvenli modda geçmişi almadan önce anahtar değişimi yapmalısınız.",
                msg_id=msg_id,
            )
            return

        with self._delivery_lock:
            messages = self.messages.fetch_history(session.client_id)
        if self.is_secure:
            for message in messages:
                message["signing_key"] = self.users.signing_key(message["sender"])
        unread = sum(1 for m in messages if m["unread"])
        payload = json.dumps({"messages": messages}, ensure_ascii=False).encode("utf-8")
        ack = make_ack(MessageType.HISTORY, msg_id=msg_id, count=len(messages), unread=unread)
        ack, payload = self._prepare_outgoing_payload(session, ack, payload)
        send_frame(session.sock, session.send_lock, ack, payload)

    def _transfer_key(self, session: ClientSession, header: dict[str, Any]) -> str:
        filename = str(header.get("filename") or "document.pdf")
        msg_id = str(header.get("msg_id") or filename)
        return f"{session.client_id}:{msg_id}"

    def _handle_file_start(
        self,
        session: ClientSession,
        header: dict[str, Any],
        is_group: bool,
    ) -> None:
        msg_id = header.get("msg_id")
        if self.is_secure and session.aes_key is None:
            self._send_error(
                session,
                "KEY_EXCHANGE_REQUIRED",
                "Güvenli modda dosya göndermeden önce anahtar değişimi yapmalısınız.",
                msg_id=msg_id,
            )
            return

        filename = str(header.get("filename") or "document.pdf")
        if not filename.lower().endswith(".pdf"):
            self._send_error(
                session,
                "INVALID_FILE_TYPE",
                "Yalnızca .pdf uzantılı dosyalar desteklenir.",
                msg_id=msg_id,
            )
            return

        resolved = self._require_targets(session, header, is_group=is_group)
        if resolved is None:
            return
        targets, group_id = resolved

        expected_size = header.get("total_size")
        if expected_size is not None and (
            isinstance(expected_size, bool)
            or not isinstance(expected_size, int)
            or expected_size < 0
        ):
            self._send_error(session, "INVALID_SIZE", "total_size geçersiz.", msg_id=msg_id)
            return

        transfer_id = self._transfer_key(session, header)
        try:
            self.storage.start_transfer(
                transfer_id=transfer_id,
                sender=session.client_id,
                target=group_id or header.get("target"),
                filename=filename,
                expected_size=expected_size,
                context=_file_context(header, is_group) if self.is_secure else None,
            )
        except ValueError as exc:
            self._send_error(session, "TRANSFER_EXISTS", str(exc), msg_id=msg_id)
            return

        relay_header = dict(header)
        relay_header["sender"] = session.client_id
        self._relay_to_targets(targets, relay_header, b"", encrypt_payload=self.is_secure)

    def _handle_file_chunk(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
        is_group: bool,
    ) -> None:
        msg_id = header.get("msg_id")
        transfer_id = self._transfer_key(session, header)
        plaintext_chunk = self._decode_incoming_payload(session, header, payload)
        if plaintext_chunk is None:
            return

        try:
            self.storage.write_chunk(transfer_id, plaintext_chunk,
                                     context=_file_context(header, is_group),
                                     index=header.get("chunk_index"))
        except (KeyError, ValueError) as exc:
            self.storage.abort_transfer(transfer_id)
            self._send_error(session, "NO_ACTIVE_TRANSFER", str(exc), msg_id=msg_id)
            return

        resolved = self._require_targets(session, header, is_group=is_group)
        if resolved is None:
            self.storage.abort_transfer(transfer_id)
            return
        targets, _ = resolved

        relay_header = dict(header)
        relay_header["sender"] = session.client_id
        self._relay_to_targets(
            targets,
            relay_header,
            plaintext_chunk,
            encrypt_payload=self.is_secure,
        )

    def _handle_file_end(
        self,
        session: ClientSession,
        header: dict[str, Any],
        is_group: bool,
    ) -> None:
        msg_id = header.get("msg_id")
        transfer_id = self._transfer_key(session, header)
        expected_size = header.get("total_size")
        expected_sha256 = header.get("sha256")

        try:
            saved_info = self.storage.finish_transfer(
                transfer_id=transfer_id,
                expected_size=expected_size,
                expected_sha256=expected_sha256,
                context=_file_context(header, is_group),
            )
        except (KeyError, ValueError) as exc:
            self._send_error(session, "TRANSFER_ERROR", str(exc), msg_id=msg_id)
            return

        resolved = self._require_targets(session, header, is_group=is_group)
        if resolved is None:
            return
        targets, group_id = resolved

        relay_header = dict(header)
        relay_header["sender"] = session.client_id
        relayed_to = self._relay_to_targets(targets, relay_header, b"", encrypt_payload=self.is_secure)

        ack_extra: dict[str, Any] = {"relayed_to": relayed_to, **saved_info}
        if group_id is not None:
            ack_extra["group_id"] = group_id
        send_frame(
            session.sock,
            session.send_lock,
            make_ack(header["type"], msg_id=msg_id, **ack_extra),
        )

    def _handle_single_pdf(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
        is_group: bool,
    ) -> None:
        msg_id = header.get("msg_id")
        plaintext_pdf = self._decode_incoming_payload(session, header, payload)
        if plaintext_pdf is None:
            return

        filename = str(header.get("filename") or "document.pdf")
        if not filename.lower().endswith(".pdf"):
            self._send_error(
                session,
                "INVALID_FILE_TYPE",
                "Yalnızca .pdf uzantılı dosyalar desteklenir.",
                msg_id=msg_id,
            )
            return

        resolved = self._require_targets(session, header, is_group=is_group)
        if resolved is None:
            return
        targets, group_id = resolved

        saved_info = self.storage.save_single_pdf(session.client_id, filename, plaintext_pdf)
        relay_header = dict(header)
        relay_header["sender"] = session.client_id
        relayed_to = self._relay_to_targets(
            targets,
            relay_header,
            plaintext_pdf,
            encrypt_payload=self.is_secure,
        )

        ack_extra: dict[str, Any] = {"relayed_to": relayed_to, **saved_info}
        if group_id is not None:
            ack_extra["group_id"] = group_id
        send_frame(
            session.sock,
            session.send_lock,
            make_ack(header["type"], msg_id=msg_id, **ack_extra),
        )


InsecureRelayServer = RelayServer
