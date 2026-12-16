"""Proje kökünden python -m client.gui ile çalıştırın."""
import sys
from collections import defaultdict
from queue import Queue, Empty
from threading import Thread
from time import strftime
from PySide6.QtCore import Qt, QTimer, QSize
from PySide6.QtWidgets import (QApplication, QWidget, QStackedWidget, QVBoxLayout,
    QHBoxLayout, QLabel, QLineEdit, QPushButton, QListWidget, QListWidgetItem,
    QScrollArea, QFileDialog, QMessageBox, QComboBox)
from crypto.key_exchange import (
    SUPPORTED_KEX_ALGORITHMS,
    decrypt_frame_payload,
    encrypt_frame_payload,
    process_key_exchange_challenge,
)
from client.file_manager import FileManager
from client.direct import RESERVED, addressed_to
from client.connection import Connection
from server.protocol import MessageType as M
from server.security import SecurityError

class GroupPanel(QWidget):
    """Grup işlemleri birebir sohbet seçiminden bağımsızdır."""

    def __init__(self):
        super().__init__()
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        layout.addWidget(label("Gruplar", "title"))
        layout.addWidget(label("Henüz kullanılamıyor", "muted"))
        self.create = button("+  Grup oluştur", self.show_notice, "soft")
        layout.addWidget(self.create)

    def show_notice(self):
        QMessageBox.information(self, "Gruplar", "Grup özelliği yakında eklenecek")


STYLE = """
QWidget {background:#f5f7fc;color:#192744;font:15px "Segoe UI","DejaVu Sans";}
#side,#card,#bar {background:white;border-radius:18px}
QLabel {background:transparent}
#title {font-size:23px;font-weight:bold}
#logo {font-size:25px;font-weight:bold;color:#5145cf}
#muted {color:#566783;font-size:13px}
#alert {color:#a04613;background:#fff1dd;padding:8px;border-radius:9px;font-size:13px}
#secure {color:#166534;background:#dcfce7;padding:8px;border-radius:9px;font-size:13px}
QPushButton {background:#5548d9;color:white;border:0;border-radius:11px;padding:13px 20px;font-weight:bold}
QPushButton:hover {background:#4436bb}
QPushButton:disabled {background:#acb4cb}
#soft {color:#5145cf;background:#eeecff;padding:10px}
#soft:hover {background:#dfdbff}
QLineEdit, QComboBox {background:white;border:1px solid #dce1ef;border-radius:11px;padding:12px}
QLineEdit:focus, QComboBox:focus {border-color:#695ce5}
QListWidget {background:white;border:0;outline:0}
QListWidget::item {padding-left:12px;border-radius:10px;color:#293759}
QListWidget::item:hover {background:#f6f6ff}
QListWidget::item:selected {background:#eae8ff;color:#4839c6}
QScrollArea {border:0}
#mine,#theirs {padding:13px 17px;border-radius:15px;background:white;border-bottom-left-radius:4px}
#mine {background:#5548d9;color:white;border-bottom-left-radius:15px;border-bottom-right-radius:4px}
"""

def box(horizontal=False, name="", margin=16):
    w = QWidget()
    w.setObjectName(name)
    layout = (QHBoxLayout if horizontal else QVBoxLayout)(w)
    layout.setContentsMargins(*([margin]*4))
    layout.setSpacing(12)
    return w, layout

def label(value="", name=""):
    w = QLabel()
    w.setTextFormat(Qt.PlainText)
    w.setText(value)
    w.setObjectName(name)
    w.setWordWrap(True)
    return w

def button(value, fn, name=""):
    w = QPushButton(value)
    w.setObjectName(name)
    w.clicked.connect(fn)
    w.setCursor(Qt.PointingHandCursor)
    return w

def network(host, port, user, commands, events):
    """Bağlantı ve yazma işlemlerini Qt iş parçacığından ayır."""
    conn = None
    try:
        conn = Connection(host, port, events)
        events.put(("connected", conn))
        conn.send(M.REGISTER, client_id=user)
        while True:
            job = commands.get()
            if job is None:
                break
            if job == "list":
                conn.send(M.LIST_CLIENTS)
            else:
                target, body, entry, aes_key = job
                if aes_key is not None:
                    iv_b64, ciphertext = encrypt_frame_payload(aes_key, body.encode("utf-8"))
                    mid = conn.send(M.TEXT, ciphertext, target=target, mode="SECURE", iv=iv_b64)
                else:
                    mid = conn.send(M.TEXT, body.encode(), target=target, mode="INSECURE")
                events.put(("sent", (mid, target, entry)))
    except Exception as exc:
        events.put(("disconnect", str(exc)))
    finally:
        if conn:
            conn.close()

class Client(QStackedWidget):
    def __init__(self):
        super().__init__()
        self.resize(1080, 710)
        self.setMinimumSize(830, 560)
        self.setWindowTitle("Halka • Mesajlaşma")
        self.setStyleSheet(STYLE)
        self.commands = None
        page, layout = box()
        card, form = box(False, "card", 32)
        card.setFixedWidth(430)
        layout.addWidget(card, 0, Qt.AlignCenter)
        form.addWidget(label("◉  Halka", "logo"))
        form.addWidget(label("Sohbete katıl", "title"))
        self.user = QLineEdit()
        self.user.setMaxLength(32)
        self.host = QLineEdit("127.0.0.1")
        self.port = QLineEdit("5555")
        self.kex_algo = QComboBox()
        self.kex_algo.addItems(SUPPORTED_KEX_ALGORITHMS)
        for title, field in zip(("Kullanıcı adı","Sunucu adresi","Port"),(self.user,self.host,self.port)):
            form.addWidget(label(title, "muted"))
            form.addWidget(field)
            field.returnPressed.connect(self.start)
        form.addWidget(label("Anahtar dağıtımı (Güvenli Mod)", "muted"))
        form.addWidget(self.kex_algo)
        self.warning = label("", "alert")
        form.addWidget(self.warning)
        self.join = button("Bağlan", self.start)
        form.addWidget(self.join)
        self.addWidget(page)

        page, layout = box(True)
        side, left = box(False, "side")
        side.setFixedWidth(280)
        layout.addWidget(side)
        left.addWidget(label("◉  Halka", "logo"))
        self.account = label("", "muted")
        left.addWidget(self.account)
        left.addSpacing(10)
        left.addWidget(label("Kullanıcılar", "title"))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Kişi ara…")
        self.search.textChanged.connect(self.refresh)
        left.addWidget(self.search)
        self.people = QListWidget()
        self.people.currentItemChanged.connect(self.select)
        left.addWidget(self.people, 1)
        self.groups = GroupPanel()
        left.addWidget(self.groups)
        left.addWidget(button("Bağlantıyı kes", lambda: self.stop(), "soft"))
        main, right = box(margin=0)
        layout.addWidget(main, 1)
        bar, row = box(True, "bar", 20)
        self.title = label("", "title")
        row.addWidget(self.title, 1)
        self.sec_badge = label("Şifreleme kapalı", "alert")
        row.addWidget(self.sec_badge)
        right.addWidget(bar)
        self.info = label("", "muted")
        right.addWidget(self.info)
        self.scroll = QScrollArea()
        self.scroll.setWidgetResizable(True)
        right.addWidget(self.scroll, 1)
        foot, row = box(True, "bar", 12)
        self.input = QLineEdit()
        self.input.setMaxLength(4000)
        self.input.returnPressed.connect(self.send)
        self.pdf = button("PDF seç", self.choose_pdf, "soft")
        row.addWidget(self.pdf)
        row.addWidget(self.input, 1)
        self.submit = button("Gönder  →", self.send)
        row.addWidget(self.submit)
        right.addWidget(foot)
        self.addWidget(page)
        self.poll = QTimer(self, interval=40)
        self.poll.timeout.connect(self.receive)
        self.sync = QTimer(self, interval=3500)
        self.sync.timeout.connect(lambda: self.commands.put("list"))
        self.deadline = QTimer(self, interval=11000, singleShot=True)
        self.deadline.timeout.connect(lambda: self.stop("Bağlantı zaman aşımına uğradı."))
        self.stop()

    def start(self):
        if self.commands is not None:
            return
        self.me = self.user.text().strip()
        host = self.host.text().strip()
        try:
            port = int(self.port.text())
            if not host or not 0 < port < 65536:
                raise ValueError
        except ValueError:
            self.warning.setText("Sunucu adresini ve portu kontrol et.")
            return
        if not self.me or self.me in ("auto","other"):
            self.warning.setText("Bir ad gir. auto ve other sunucuya ayrılmıştır.")
            return
        self.join.setEnabled(False)
        self.warning.setText("Bağlanıyor…")
        self.history, self.unread, self.drafts = defaultdict(list), defaultdict(int), {}
        self.pending, self.early = {}, {}
        self.online, self.target = set(), None
        self.server_mode, self.aes_key = "insecure", None
        self.selected_kex = self.kex_algo.currentText()
        self._pending_kex_id = self._pending_kex_key = None
        self.files = FileManager()
        self.connection = None
        self.events, self.commands = Queue(), Queue()
        Thread(target=network, args=(host,port,self.me,self.commands,self.events), daemon=True).start()
        self.poll.start()
        self.deadline.start()

    def _set_security_badge(self, text, secure=False):
        self.sec_badge.setText(text)
        self.sec_badge.setObjectName("secure" if secure else "alert")
        self.sec_badge.style().unpolish(self.sec_badge)
        self.sec_badge.style().polish(self.sec_badge)

    def stop(self, reason=""):
        for timer in (self.poll,self.sync,self.deadline):
            timer.stop()
        if self.commands is not None:
            self.files.close()
            self.commands.put(None)
        self.commands = None
        self.aes_key = None
        self._pending_kex_id = self._pending_kex_key = None
        self.setCurrentIndex(0)
        self.join.setEnabled(True)
        self.warning.setText(reason or "Mesajlar şifrelenmez ve sunucuda görülebilir.")
        self.input.clear()
        self.search.blockSignals(True)
        self.search.clear()
        self.search.blockSignals(False)
        self.user.setFocus()

    def closeEvent(self, event):
        self.stop()
        event.accept()

    def refresh(self):
        self.people.blockSignals(True)
        self.people.clear()
        keys = self.online.union(self.history, self.drafts, {self.target}) - RESERVED
        for key in sorted(keys, key=lambda x:(x not in self.online,x.casefold())):
            if self.search.text().casefold() not in key.casefold():
                continue
            title = ("●   " if key in self.online else "○   ") + key
            if self.unread[key]:
                title += f"   ({self.unread[key]})"
            item = QListWidgetItem(title)
            item.setData(Qt.UserRole, key)
            item.setSizeHint(QSize(0,52))
            self.people.addItem(item)
            if key == self.target:
                self.people.setCurrentItem(item)
        self.people.blockSignals(False)
        active = self.target in self.online
        self.title.setText(self.target or "Birebir sohbet")
        status = "●  Çevrim içi" if active else "Çevrim dışı"
        self.info.setText(status if self.target else "Kullanıcılar listesinden bir kişi seç.")
        for control in (self.input, self.submit, self.pdf):
            control.setEnabled(active)
        self.input.setPlaceholderText("Mesaj yaz…" if active else "Çevrim içi bir kişi seç…")

    def select(self, item, previous):
        if item:
            self.drafts[self.target] = self.input.text()
            self.target = item.data(Qt.UserRole)
            self.input.setText(self.drafts.get(self.target,""))
            self.unread[self.target] = 0
            QTimer.singleShot(0, self.update_view)

    def update_view(self):
        self.refresh()
        self.render()
        self.input.setFocus()

    def render(self):
        area, col = box()
        col.addStretch()
        if not self.target:
            col.addWidget(label("Mesaj veya PDF göndermek için bir kişi seç.", "muted"), 0, Qt.AlignCenter)
            col.addStretch()
        elif not self.history[self.target]:
            hint = label("Henüz mesaj yok. İlk mesajı sen yaz.", "muted")
            col.addWidget(hint, 0, Qt.AlignCenter)
            col.addStretch()
        for sender, body, stamp, status in self.history[self.target]:
            mine = sender == self.me
            align = Qt.AlignRight if mine else Qt.AlignLeft
            bubble = label(body, "mine" if mine else "theirs")
            bubble.setWordWrap(False)
            bubble.setParent(area)
            bubble.ensurePolished()
            bubble.setFixedWidth(min(self.input.fontMetrics().horizontalAdvance(body)+42, max(285,int(self.scroll.width()*.72))))
            bubble.setWordWrap(self.input.fontMetrics().horizontalAdvance(body)+42 > bubble.width())
            bubble.setMinimumHeight(bubble.heightForWidth(bubble.width()))
            bubble.setTextInteractionFlags(Qt.TextSelectableByMouse)
            col.addWidget(bubble,0,align)
            col.addWidget(label(stamp + status,"muted"),0,align)
        self.scroll.setWidget(area)
        QTimer.singleShot(0,self.bottom)

    def bottom(self):
        bar = self.scroll.verticalScrollBar()
        bar.setValue(bar.maximum())

    def choose_pdf(self):
        peer, connection = self.target, self.connection
        if peer not in self.online or not connection:
            return
        path, _ = QFileDialog.getOpenFileName(self, "PDF seç", "", "PDF (*.pdf *.PDF)")
        if not path or not self.commands or connection is not self.connection:
            return
        if peer not in self.online:
            QMessageBox.warning(self, "PDF", "Alıcı çevrim dışı.")
            return
        result = self.files.send(connection, peer, path)
        if result.startswith("[HATA]"):
            QMessageBox.warning(self, "PDF", result)
            return
        self.upload_entry = self.record(peer, self.me, result)

    def record(self, peer, sender, body):
        entry = [sender, body, strftime("%H:%M"), ""]
        self.history[peer].append(entry)
        if peer == self.target:
            self.render()
        elif sender != self.me:
            self.unread[peer] += 1
            self.refresh()
        return entry

    def progress(self, message):
        if message:
            self.upload_entry[1] = message
            if self.files.upload.target == self.target:
                self.render()

    def send(self):
        body = self.input.text().strip()
        if body and self.submit.isEnabled():
            entry = [self.me, body, strftime("%H:%M"), "  ·  Gönderiliyor"]
            self.history[self.target].append(entry)
            self.commands.put((self.target,body,entry,self.aes_key))
            self.input.clear()
            self.render()

    def confirm(self, mid, header):
        if mid not in self.pending:
            self.early[mid] = header
            return
        key, entry = self.pending.pop(mid)
        recipients = header.get("relayed_to",[])
        ok = header["type"] == M.ACK and header.get("status") == "OK" and recipients == [key]
        entry[3] = ("  ·  İletildi" if ok else "  ·  Gönderim doğrulanamadı")
        if key == self.target:
            self.render()

    def timeout_notice(self, sender, message):
        if sender:
            self.record(sender, sender, message)
        else:
            self.progress(message)

    def receive(self):
        self.files.expire(self.timeout_notice)
        for _ in range(50):
            try:
                kind, data = self.events.get_nowait()
            except Empty:
                return
            if kind == "disconnect":
                return self.stop("Bağlantı kesildi. " + data)
            if kind == "connected":
                self.connection = data
                continue
            if kind == "pdf":
                self.progress(data)
                continue
            if kind == "sent":
                mid,key,entry = data
                self.pending[mid] = (key,entry)
                if mid in self.early:
                    self.confirm(mid,self.early.pop(mid))
                continue
            h, payload = data
            action = h.get("action")
            if h["type"] in (M.TEXT, M.FILE_START, M.FILE_CHUNK, M.FILE_END):
                if not addressed_to(h, self.me):
                    continue
                sender = h["sender"]
                if h["type"] == M.TEXT:
                    text_bytes = payload
                    if h.get("mode") == "SECURE":
                        if self.aes_key is None:
                            self.record(sender, sender, "[HATA] Şifreli mesaj için AES anahtarı hazır değil.")
                            continue
                        try:
                            text_bytes = decrypt_frame_payload(self.aes_key, h.get("iv"), payload)
                        except SecurityError as exc:
                            self.record(sender, sender, f"[HATA] {exc.detail}")
                            continue
                    self.record(sender, sender, text_bytes.decode("utf8", "replace"))
                else:
                    result = self.files.receive(h, payload)
                    if result and (h["type"] == M.FILE_END or result.startswith("[HATA]")):
                        self.record(sender, sender, result)
            elif h["type"] == M.KEY_EXCHANGE_CHALLENGE:
                if h.get("msg_id") != self._pending_kex_id or not self.connection:
                    continue
                try:
                    aes_key, finish_fields = process_key_exchange_challenge(h, algorithm=self.selected_kex)
                except SecurityError as exc:
                    return self.stop(exc.detail)
                self._pending_kex_key = aes_key
                self.connection.send(M.KEY_EXCHANGE_FINISH, msg_id=self._pending_kex_id, **finish_fields)
            elif h["type"] in (M.ACK, M.ERROR) and self.files.matches(h):
                result = self.files.reply(h)
                if result:
                    self.progress(self.files.upload.path.name + " · " + result)
            elif h["type"] == M.ERROR and not self.sync.isActive():
                return self.stop(h.get("detail","Kullanıcı adı kabul edilmedi."))
            elif h["type"] == M.ACK and action == "KEY_EXCHANGE":
                if h.get("msg_id") != self._pending_kex_id or self._pending_kex_key is None:
                    continue
                self.aes_key = self._pending_kex_key
                self.files.aes_key = self.aes_key
                self._pending_kex_key = None
                algo = h.get("algorithm", self.selected_kex)
                self._set_security_badge(f"Şifreli · {algo} · AES-128", secure=True)
                self.deadline.stop()
                self.account.setText(f"●  {self.me}   ·   {algo}")
                self.setCurrentIndex(1)
                self.sync.start()
                self.update_view()
            elif h["type"] == M.ACK and action in (M.REGISTER,M.LIST_CLIENTS):
                self.online = set(h["connected_clients"]) - {self.me} - RESERVED
                if action == M.REGISTER:
                    self.server_mode = h.get("mode", "insecure")
                    if self.server_mode == "secure":
                        self.warning.setText(f"Anahtar dağıtımı yapılıyor ({self.selected_kex})…")
                        self._pending_kex_id = self.connection.send(M.KEY_EXCHANGE_INIT, algorithm=self.selected_kex)
                    else:
                        self._set_security_badge("Şifreleme kapalı", secure=False)
                        self.deadline.stop()
                        self.account.setText("●  " + self.me + "   ·   Bağlı")
                        self.setCurrentIndex(1)
                        self.sync.start()
                        self.update_view()
                else:
                    self.refresh()
            elif action == M.TEXT or h["type"] == M.ERROR:
                self.confirm(h.get("msg_id"),h)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = Client()
    window.show()
    sys.exit(app.exec())
