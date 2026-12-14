from dataclasses import dataclass, field
import logging
import socket
import threading
from typing import Any

from server.config import ServerConfig
from server.protocol import (
    MessageType,
    ProtocolError,
    make_ack,
    make_error,
    read_frame,
    send_frame,
)
from server.storage import FileStorageManager


logger = logging.getLogger("secure_messaging_server")


@dataclass
class ClientSession:
    client_id: str
    sock: socket.socket
    addr: tuple[str, int]
    send_lock: threading.Lock = field(default_factory=threading.Lock)


class InsecureRelayServer:
    def __init__(self, config: ServerConfig | None = None) -> None:
        self.config = config or ServerConfig()
        self.storage = FileStorageManager(self.config.received_dir)
        self._clients: dict[str, ClientSession] = {}
        self._clients_lock = threading.Lock()
        self._stop_event = threading.Event()
        self._server_sock: socket.socket | None = None
        self._threads: list[threading.Thread] = []
        self._anon_counter = 0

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
            "[GÜVENSİZ MOD] Sunucu dinlemede -> %s:%s (kayıt klasörü: %s)",
            self.config.host,
            self.port,
            self.config.received_dir,
        )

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
                session.sock.close()
            except OSError:
                pass

    def connected_client_ids(self) -> list[str]:
        with self._clients_lock:
            return sorted(self._clients.keys())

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
            existing = self._clients.get(clean_id)
            if existing is not None and existing is not session:
                raise ProtocolError(f"Bu istemci kimliği zaten kullanımda: {clean_id}")
            old_id = session.client_id
            if old_id in self._clients and old_id != clean_id:
                del self._clients[old_id]
            session.client_id = clean_id
            self._clients[clean_id] = session
        return clean_id

    def _unregister_session(self, session: ClientSession) -> None:
        with self._clients_lock:
            if self._clients.get(session.client_id) is session:
                del self._clients[session.client_id]
        self.storage.abort_sender_transfers(session.client_id)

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

    def _relay_to_targets(
        self,
        targets: list[ClientSession],
        header: dict[str, Any],
        payload: bytes,
    ) -> list[str]:
        relayed_to: list[str] = []
        for dest in targets:
            send_frame(dest.sock, dest.send_lock, header, payload)
            relayed_to.append(dest.client_id)
        return relayed_to

    def _handle_client(self, client_sock: socket.socket, addr: tuple[str, int]) -> None:
        session = ClientSession(
            client_id=self._next_anon_id(),
            sock=client_sock,
            addr=addr,
        )
        with self._clients_lock:
            self._clients[session.client_id] = session
        logger.info("Bağlantı kabul edildi: %s:%s (id=%s)", addr[0], addr[1], session.client_id)

        try:
            while not self._stop_event.is_set():
                header, payload = read_frame(
                    client_sock,
                    max_header_bytes=self.config.max_header_bytes,
                    max_payload_bytes=self.config.max_payload_bytes,
                )
                self._dispatch_frame(session, header, payload)
        except EOFError:
            logger.info("Bağlantı kapandı: %s (%s:%s)", session.client_id, addr[0], addr[1])
        except ProtocolError as exc:
            logger.warning("Protokol hatası (%s): %s", session.client_id, exc)
            self._send_error(session, "PROTOCOL_ERROR", str(exc))
        except OSError as exc:
            if not self._stop_event.is_set():
                logger.warning("Soket hatası (%s): %s", session.client_id, exc)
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

        if msg_type == MessageType.REGISTER:
            requested_id = str(header.get("client_id") or header.get("sender") or "")
            try:
                cid = self._register_session(session, requested_id)
            except ProtocolError as exc:
                self._send_error(session, "REGISTER_FAILED", str(exc), msg_id=msg_id)
                return
            logger.info("İstemci kayıt oldu: %s (%s:%s)", cid, session.addr[0], session.addr[1])
            send_frame(
                session.sock,
                session.send_lock,
                make_ack(
                    MessageType.REGISTER,
                    msg_id=msg_id,
                    client_id=cid,
                    connected_clients=self.connected_client_ids(),
                ),
            )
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

        if msg_type == MessageType.TEXT:
            self._handle_text(session, header, payload)
            return

        if msg_type == MessageType.FILE_START:
            self._handle_file_start(session, header)
            return

        if msg_type == MessageType.FILE_CHUNK:
            self._handle_file_chunk(session, header, payload)
            return

        if msg_type == MessageType.FILE_END:
            self._handle_file_end(session, header)
            return

        if msg_type == MessageType.PDF:
            self._handle_single_pdf(session, header, payload)
            return

        self._send_error(
            session,
            "UNSUPPORTED_TYPE",
            f"Desteklenmeyen mesaj tipi: {msg_type}",
            msg_id=msg_id,
        )

    def _require_targets(
        self,
        session: ClientSession,
        header: dict[str, Any],
    ) -> list[ClientSession] | None:
        target = header.get("target")
        msg_id = header.get("msg_id")
        targets = self._resolve_targets(session.client_id, target)
        if not targets:
            detail = (
                f"Hedef istemci bağlı değil: {target}"
                if target
                else "Mesajı iletecek başka bağlı istemci yok."
            )
            self._send_error(session, "NO_TARGET_CLIENT", detail, msg_id=msg_id)
            return None
        return targets

    def _handle_text(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
    ) -> None:
        msg_id = header.get("msg_id")
        try:
            text = payload.decode("utf-8")
        except UnicodeDecodeError as exc:
            self._send_error(session, "INVALID_UTF8", f"Metin UTF-8 değil: {exc}", msg_id=msg_id)
            return

        targets = self._require_targets(session, header)
        if targets is None:
            return

        relay_header = dict(header)
        relay_header["mode"] = "INSECURE"
        relay_header["sender"] = session.client_id

        target_names = ", ".join(t.client_id for t in targets)
        logger.info("[GÜVENSİZ MOD] [%s -> %s] METİN: %s", session.client_id, target_names, text)

        relayed_to = self._relay_to_targets(targets, relay_header, payload)
        send_frame(
            session.sock,
            session.send_lock,
            make_ack(MessageType.TEXT, msg_id=msg_id, relayed_to=relayed_to),
        )

    def _transfer_key(self, session: ClientSession, header: dict[str, Any]) -> str:
        filename = str(header.get("filename") or "document.pdf")
        msg_id = str(header.get("msg_id") or filename)
        return f"{session.client_id}:{msg_id}"

    def _handle_file_start(self, session: ClientSession, header: dict[str, Any]) -> None:
        msg_id = header.get("msg_id")
        filename = str(header.get("filename") or "document.pdf")
        if not filename.lower().endswith(".pdf"):
            self._send_error(
                session,
                "INVALID_FILE_TYPE",
                "Yalnızca .pdf uzantılı dosyalar desteklenir.",
                msg_id=msg_id,
            )
            return

        targets = self._require_targets(session, header)
        if targets is None:
            return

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
                target=header.get("target"),
                filename=filename,
                expected_size=expected_size,
            )
        except ValueError as exc:
            self._send_error(session, "TRANSFER_EXISTS", str(exc), msg_id=msg_id)
            return

        relay_header = dict(header)
        relay_header["mode"] = "INSECURE"
        relay_header["sender"] = session.client_id
        self._relay_to_targets(targets, relay_header, b"")
        logger.info(
            "[GÜVENSİZ MOD] PDF aktarımı başladı: %s -> %s (%s)",
            session.client_id,
            ", ".join(t.client_id for t in targets),
            filename,
        )

    def _handle_file_chunk(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
    ) -> None:
        msg_id = header.get("msg_id")
        transfer_id = self._transfer_key(session, header)
        try:
            self.storage.write_chunk(transfer_id, payload)
        except KeyError as exc:
            self._send_error(session, "NO_ACTIVE_TRANSFER", str(exc), msg_id=msg_id)
            return

        targets = self._require_targets(session, header)
        if targets is None:
            self.storage.abort_transfer(transfer_id)
            return

        relay_header = dict(header)
        relay_header["mode"] = "INSECURE"
        relay_header["sender"] = session.client_id
        self._relay_to_targets(targets, relay_header, payload)

    def _handle_file_end(self, session: ClientSession, header: dict[str, Any]) -> None:
        msg_id = header.get("msg_id")
        transfer_id = self._transfer_key(session, header)
        expected_size = header.get("total_size")
        expected_sha256 = header.get("sha256")

        try:
            saved_info = self.storage.finish_transfer(
                transfer_id=transfer_id,
                expected_size=expected_size,
                expected_sha256=expected_sha256,
            )
        except (KeyError, ValueError) as exc:
            self._send_error(session, "TRANSFER_ERROR", str(exc), msg_id=msg_id)
            return

        targets = self._require_targets(session, header)
        if targets is None:
            return

        relay_header = dict(header)
        relay_header["mode"] = "INSECURE"
        relay_header["sender"] = session.client_id
        relayed_to = self._relay_to_targets(targets, relay_header, b"")

        logger.info(
            "[GÜVENSİZ MOD] PDF kaydedildi ve iletildi: %s (%s byte) -> %s",
            saved_info["saved_as"],
            saved_info["bytes_received"],
            ", ".join(relayed_to),
        )
        send_frame(
            session.sock,
            session.send_lock,
            make_ack(
                MessageType.FILE_END,
                msg_id=msg_id,
                relayed_to=relayed_to,
                **saved_info,
            ),
        )

    def _handle_single_pdf(
        self,
        session: ClientSession,
        header: dict[str, Any],
        payload: bytes,
    ) -> None:
        msg_id = header.get("msg_id")
        filename = str(header.get("filename") or "document.pdf")
        if not filename.lower().endswith(".pdf"):
            self._send_error(
                session,
                "INVALID_FILE_TYPE",
                "Yalnızca .pdf uzantılı dosyalar desteklenir.",
                msg_id=msg_id,
            )
            return

        targets = self._require_targets(session, header)
        if targets is None:
            return

        saved_info = self.storage.save_single_pdf(session.client_id, filename, payload)
        relay_header = dict(header)
        relay_header["mode"] = "INSECURE"
        relay_header["sender"] = session.client_id
        relayed_to = self._relay_to_targets(targets, relay_header, payload)

        logger.info(
            "[GÜVENSİZ MOD] PDF kaydedildi ve iletildi: %s (%s byte) -> %s",
            saved_info["saved_as"],
            saved_info["bytes_received"],
            ", ".join(relayed_to),
        )
        send_frame(
            session.sock,
            session.send_lock,
            make_ack(
                MessageType.PDF,
                msg_id=msg_id,
                relayed_to=relayed_to,
                **saved_info,
            ),
        )
