"""Proje kökünden python -m client.gui ile çalıştırın."""
import sys
import json
from collections import defaultdict
from datetime import datetime
from queue import Queue, Empty
from threading import Thread
from time import strftime
from uuid import uuid4
from PySide6.QtCore import Qt, QTimer, QSize, QVariantAnimation, QEasingCurve, QRectF
from PySide6.QtWidgets import (QApplication, QWidget, QStackedWidget, QVBoxLayout,
    QHBoxLayout, QLabel, QLineEdit, QPushButton, QListWidget, QListWidgetItem,
    QScrollArea, QFileDialog, QMessageBox, QGridLayout, QButtonGroup, QComboBox, QGraphicsDropShadowEffect)
from crypto.key_exchange import (
    SUPPORTED_KEX_ALGORITHMS,
    decrypt_frame_payload,
    process_key_exchange_challenge,
)
from pathlib import Path
from PySide6.QtCore import QObject, QUrl
from PySide6.QtGui import (QDesktopServices, QPainter, QPainterPath, QColor,
    QLinearGradient, QFont, QPen, QIntValidator)
from PySide6.QtWidgets import QProgressBar
from client.pdf_cards import send_packet, Card, Cards, size_text, SENDING, DOWNLOADING
from client.direct import RESERVED, addressed_to, is_peer
from client.connection import Connection
from crypto.signatures import verify, verify_history
from client.signup import SignUpError, sign_up_user
from server.protocol import MessageType as M
from server.security import SecurityError

from client.group_chat import GroupPanel, GroupKey, GroupRequest, GroupHistory, HistoryJob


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


class Choices(QWidget):
    def __init__(self, options):
        super().__init__()
        self.setObjectName("choices")
        self.group = QButtonGroup(self)
        self.values = []
        grid = QGridLayout(self)
        grid.setContentsMargins(0, 0, 0, 0)
        grid.setSpacing(6)
        for i, (title, value) in enumerate(options):
            item = QPushButton(title)
            item.setObjectName(value)
            item.setCheckable(True)
            item.setCursor(Qt.PointingHandCursor)
            self.group.addButton(item, i)
            self.values.append(value)
            grid.addWidget(item, i // 2, i % 2)
            grid.setColumnStretch(i % 2, 1)
        self.setCurrentIndex(0)

    def setCurrentIndex(self, index):
        self.group.button(index).setChecked(True)

    def findData(self, value):
        return self.values.index(value)

    def currentData(self):
        return self.values[self.group.checkedId()]

    def currentText(self):
        return self.group.checkedButton().text()


PURPLE = "#512da8"


class Panel(QWidget):
    def __init__(self, parent):
        super().__init__(parent)
        self.resize(480, 640)
        self.left = False
        self.message = QLabel(self)
        self.message.setGeometry(10, 324, 460, 70)
        self.message.setAlignment(Qt.AlignCenter)
        self.message.setStyleSheet("color:white;font-size:16px")
        self.switch = QPushButton(self)
        self.switch.setGeometry(142, 414, 196, 46)
        self.switch.setStyleSheet("""
            QPushButton {border:2px solid white;background:transparent;color:white}
            QPushButton:hover {background:rgba(255,255,255,35)}
        """)
        self.mode(False)

    def mode(self, register):
        self.left = register
        self.message.setText("Hesabın varsa giriş yaparak devam et." if register
                             else "Mesajlaşmaya başlamak için hesap oluştur.")
        self.switch.setText("GİRİŞ YAP" if register else "KAYIT OL")
        self.update()

    def paintEvent(self, event):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.save()
        if self.left:
            p.translate(480, 0)
            p.scale(-1, 1)
        path = QPainterPath()
        path.moveTo(0, 135)
        path.quadTo(0, 0, 135, 0)
        path.lineTo(454, 0)
        path.quadTo(480, 0, 480, 26)
        path.lineTo(480, 614)
        path.quadTo(480, 640, 454, 640)
        path.lineTo(135, 640)
        path.quadTo(0, 640, 0, 505)
        path.closeSubpath()
        grad = QLinearGradient(0, 0, 480, 120)
        grad.setColorAt(0, QColor("#5c6bc0"))
        grad.setColorAt(1, QColor(PURPLE))
        p.fillPath(path, grad)
        p.restore()
        p.setPen(QPen(Qt.white, 6, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        bubble = QPainterPath()
        bubble.arcMoveTo(QRectF(180, 125, 120, 112), 245)
        bubble.arcTo(QRectF(180, 125, 120, 112), 245, 330)
        bubble.lineTo(184, 242)
        bubble.closeSubpath()
        p.drawPath(bubble)
        p.drawRoundedRect(218, 176, 44, 34, 6, 6)
        p.drawArc(227, 150, 26, 46, 0, 180*16)
        p.drawLine(240, 190, 240, 197)
        p.setFont(QFont("Segoe UI", 27, QFont.Bold))
        p.drawText(self.rect().adjusted(0, 255, 0, -310), Qt.AlignCenter,
                   "Hoş geldin!" if self.left else "Merhaba!")


def history_stamp(value):
    """Sunucunun UTC zamanını yerel saate çevir. Bugün değilse tarihi de göster."""
    try:
        moment = datetime.fromisoformat(value).astimezone()
    except (TypeError, ValueError):
        return ""
    if moment.date() == datetime.now().date():
        return moment.strftime("%H:%M")
    return moment.strftime("%d.%m %H:%M")

def network(host, port, user, commands, events, password):
    """Bağlantı ve yazma işlemlerini Qt iş parçacığından ayır."""
    history = GroupHistory()
    conn = None
    try:
        try:
            conn = Connection(host, port, events, secure=password is not None)
        except TimeoutError:
            events.put(("disconnect", f"{host}:{port} yanıt vermedi. Sunucu IP’sini, ağı ve güvenlik duvarını kontrol edin."))
            return
        except ConnectionRefusedError:
            events.put(("disconnect", f"{host}:{port} bağlantıyı reddetti. Sunucunun bu adreste çalıştığını kontrol edin."))
            return
        events.put(("connected", conn))
        if password is None:
            conn.send(M.REGISTER, client_id=user)
        else:
            try:
                conn.send(M.LOGIN, username=user, password=password)
            except ValueError as exc:
                events.put(("login_error", str(exc)))
                return
            del password
        while True:
            job = commands.get()
            if job is None:
                break
            if isinstance(job, GroupRequest):
                conn.send(job.action, msg_id=job.mid, **job.fields)
            elif isinstance(job, HistoryJob):
                history.run(job, events)
            elif isinstance(job, dict):
                send_packet(conn, **job)
            elif job == "list":
                conn.send(M.LIST_CLIENTS)
            else:
                target, body, entry, aes_key = job
                if isinstance(target, GroupKey):
                    action, address = M.GROUP_TEXT, {"group_id": target.id}
                else:
                    action, address = M.TEXT, {"target": target}
                if aes_key is not None:
                    mid = conn.send(action, body.encode(), **address, aes_key=aes_key)
                else:
                    mid = conn.send(action, body.encode(), **address, mode="INSECURE")
                events.put(("sent", (mid, target, entry)))
    except Exception as exc:
        events.put(("disconnect", str(exc)))
    finally:
        history.close()
        if conn:
            conn.close()

class Client(QStackedWidget):
    def __init__(self):
        super().__init__()
        area = self.screen().availableGeometry()
        self.setMinimumSize(760, 490)
        self.resize(min(1080, area.width()-40), min(710, area.height()-64))
        app_name = "Yaşasın ırkımız Çin’e bedel üçümüz"
        self.setWindowTitle(f"{app_name} • Mesajlaşma")
        self.setStyleSheet(STYLE)
        self.commands = None
        self.addWidget(self.login_page())

        page, layout = box(True)
        side, left = box(False, "side", 12)
        left.setSpacing(6)
        side.setFixedWidth(246)
        layout.addWidget(side)
        left.addWidget(label(f"◉  {app_name}", "logo"))
        self.account = label("", "muted")
        left.addWidget(self.account)
        left.addWidget(label("Kullanıcılar", "title"))
        self.search = QLineEdit()
        self.search.setPlaceholderText("Kişi ara…")
        self.search.textChanged.connect(self.refresh)
        left.addWidget(self.search)
        self.people = QListWidget()
        self.people.currentItemChanged.connect(self.select)
        left.addWidget(self.people, 1)
        self.groups = GroupPanel(self)
        left.addWidget(self.groups, 1)
        left.addWidget(button("Bağlantıyı kes", lambda: self.stop(), "soft"))
        main, right = box(margin=0)
        layout.addWidget(main, 1)
        bar, row = box(True, "bar", 12)
        self.title = label("", "title")
        row.addWidget(self.title, 1)
        self.sec_badge = label("Şifreleme kapalı", "alert")
        self.sec_badge.setWordWrap(False)
        self.members = button("Üyeler", lambda: self.groups.dialog(self.target), "soft")
        row.addWidget(self.members)
        row.addWidget(self.sec_badge)
        right.addWidget(bar)
        self.info = label("", "muted")
        right.addWidget(self.info)
        self.error = label("", "alert")
        self.error.hide()
        self.error_timer = QTimer(self, interval=6500, singleShot=True)
        self.error_timer.timeout.connect(self.error.hide)
        right.addWidget(self.error)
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

    def update_mode(self):
        secure = self.mode.currentData() == "secure"
        self.mode.setEnabled(not self.register and self.commands is None)
        self.panel.switch.setEnabled(secure and self.commands is None and self.form.isEnabled())
        self.password.setVisible(secure)
        self.repeat.setVisible(secure and self.register)
        if not secure:
            self.password.clear()
            self.repeat.clear()
        self.join.setText(("KAYIT OL" if self.register else "GİRİŞ YAP") if secure else "DEMOYA KATIL")
        self.kex_label.setVisible(secure)
        self.kex_algo.setVisible(secure)
        self.show_warning("")

    def show_warning(self, text):
        self.warning.setText(text)
        self.warning.setVisible(bool(text))

    def login_page(self):
        page, outer = box(margin=12)
        page.setMinimumSize(984, 664)
        page.setObjectName("window")
        page.setStyleSheet("""
        #window {background:qlineargradient(x1:0,y1:0,x2:1,y2:0,stop:0 #e2e2e2,stop:1 #c9d6ff)}
        QWidget {background:transparent}
        #card {background:white;border-radius:26px}
        QLabel {color:#24202e;font-size:15px}
        QLineEdit,QComboBox {background:#eeeef1;color:#222;border:1px solid transparent;
            border-radius:8px;padding:0 12px;min-height:40px;font-size:15px}
        QLineEdit:focus,QComboBox:focus {border-color:#512da8}
        QComboBox:disabled {color:#888}
        QPushButton {background:#512da8;color:white;border:none;padding:0;border-radius:8px;
            min-height:40px;font-size:15px;font-weight:bold}
        QPushButton:hover {background:#6441bb}
        #choices QPushButton {background:#eeeef1;color:#444}
        #choices QPushButton:hover {background:#dedbea}
        #choices QPushButton#secure:checked {background:#157347;color:white}
        #choices QPushButton#insecure:checked {background:#b42332;color:white}
        """)
        card = QWidget()
        card.setObjectName("card")
        card.setFixedSize(960, 640)
        outer.addWidget(card, 0, Qt.AlignCenter)
        shadow = QGraphicsDropShadowEffect(card)
        shadow.setBlurRadius(32)
        shadow.setOffset(0, 9)
        shadow.setColor(QColor(30, 20, 60, 70))
        card.setGraphicsEffect(shadow)
        self.form = QWidget(card)
        self.form.resize(480, 640)
        layout = QVBoxLayout(self.form)
        layout.setContentsMargins(48, 12, 48, 12)
        layout.setSpacing(7)
        layout.addStretch()
        self.login_title = QLabel("Giriş Yap", alignment=Qt.AlignCenter)
        self.login_title.setStyleSheet("font-size:36px;font-weight:bold;margin-bottom:10px")
        layout.addWidget(self.login_title)
        self.user = QLineEdit(placeholderText="Kullanıcı adı")
        self.user.setMaxLength(32)
        layout.addWidget(self.user)
        self.password = self.secret(layout, "Şifre")
        self.repeat = self.secret(layout, "Şifre tekrar")
        self.repeat.hide()
        heading = QLabel("Bağlantı ayarları")
        heading.setStyleSheet("font-weight:bold;font-size:18px;margin-top:6px")
        layout.addWidget(heading)
        row = QHBoxLayout()
        layout.addLayout(row)
        self.host = QLineEdit("127.0.0.1")
        self.port = QLineEdit("5555")
        self.port.setValidator(QIntValidator(1, 65535, self))
        for name, edit, size in [("Sunucu IP adresi", self.host, 2), ("Port", self.port, 1)]:
            column = QVBoxLayout()
            column.setSpacing(4)
            column.addWidget(QLabel(name))
            column.addWidget(edit)
            row.addLayout(column, size)
        self.mode = Choices([("Güvenli", "secure"), ("Güvensiz demo", "insecure")])
        layout.addWidget(self.mode)
        self.kex_label = label("Anahtar dağıtımı", "muted")
        layout.addWidget(self.kex_label)
        self.kex_algo = QComboBox()
        self.kex_algo.addItems(list(SUPPORTED_KEX_ALGORITHMS))
        layout.addWidget(self.kex_algo)
        self.mode.group.idToggled.connect(lambda _, checked: checked and self.update_mode())
        self.join = button("GİRİŞ YAP", self.submit_form)
        self.join.setFixedSize(210, 46)
        layout.addWidget(self.join, 0, Qt.AlignCenter)
        self.warning = label("", "alert")
        self.warning.setAlignment(Qt.AlignCenter)
        layout.addWidget(self.warning)
        layout.addStretch()
        self.register = False
        self.panel = Panel(card)
        self.panel.move(480, 0)
        self.animation = QVariantAnimation(self)
        self.animation.setDuration(500)
        self.animation.setEasingCurve(QEasingCurve.InOutCubic)
        self.animation.valueChanged.connect(self.slide)
        self.animation.finished.connect(self.finish)
        self.panel.switch.clicked.connect(self.toggle)
        for edit in (self.user, self.password, self.repeat, self.host, self.port):
            edit.returnPressed.connect(self.submit_form)
        for item in page.findChildren(QPushButton):
            item.setCursor(Qt.PointingHandCursor)
        login = QScrollArea()
        login.setWidgetResizable(True)
        login.setWidget(page)
        return login

    def secret(self, layout, hint):
        edit = QLineEdit(placeholderText=hint)
        edit.setEchoMode(QLineEdit.Password)
        button = QPushButton("Göster", edit)
        button.setGeometry(306, 1, 74, 40)
        button.setStyleSheet("background:transparent;color:#512da8;font-size:13px")
        edit.setTextMargins(0, 0, 73, 0)

        def reveal():
            hidden = edit.echoMode() == QLineEdit.Password
            edit.setEchoMode(QLineEdit.Normal if hidden else QLineEdit.Password)
            button.setText("Gizle" if hidden else "Göster")

        button.clicked.connect(reveal)
        layout.addWidget(edit)
        return edit

    def toggle(self):
        self.panel.switch.setEnabled(False)
        self.form.setEnabled(False)
        self.animation.setStartValue(self.panel.x())
        self.animation.setEndValue(480 if self.register else 0)
        self.animation.start()

    def slide(self, x):
        self.panel.move(x, 0)
        self.form.move(480 - x, 0)
        register = x < 240
        if register == self.register:
            return
        self.register = register
        self.panel.mode(register)
        self.login_title.setText("Kayıt Ol" if register else "Giriş Yap")
        self.join.setText("KAYIT OL" if register else "GİRİŞ YAP")
        self.repeat.setVisible(register)
        for edit in (self.password, self.repeat):
            edit.clear()
            edit.setEchoMode(QLineEdit.Password)
            edit.findChild(QPushButton).setText("Göster")
        self.update_mode()

    def finish(self):
        self.form.setEnabled(True)
        self.update_mode()
        self.user.setFocus()

    def submit_form(self):
        if not self.register or self.mode.currentData() == "insecure":
            self.start()
            return
        host = self.host.text().strip()
        try:
            port = int(self.port.text())
            if not host or not 0 < port < 65536:
                raise ValueError
        except ValueError:
            self.show_warning("Sunucu adresini ve portu kontrol et.")
            return

        username = self.user.text().strip()
        password = self.password.text()
        if password != self.repeat.text():
            self.show_warning("Şifreler eşleşmiyor.")
            return

        self.join.setEnabled(False)
        try:
            result = sign_up_user(
                host,
                port,
                username,
                password,
                confirm=self.repeat.text(),
                mode=self.mode.currentData(),
                kex_algorithm=self.kex_algo.currentText(),
            )
        except SignUpError as exc:
            self.show_warning(exc.detail)
            self.join.setEnabled(True)
            return

        QMessageBox.information(
            self,
            "Üye Ol",
            f"'{result['username']}' için kayıt tamamlandı.",
        )
        self.join.setEnabled(True)
        self.toggle()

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
            self.show_warning("Sunucu adresini ve portu kontrol et.")
            return
        if not self.me or self.me in ("auto","other"):
            self.show_warning("Bir ad gir. auto ve other sunucuya ayrılmıştır.")
            return
        password = self.password.text() if self.mode.currentData() == "secure" else None
        if password is not None and not password.strip():
            self.show_warning("Şifre gerekli.")
            return
        self.password.clear()
        self.password.setEchoMode(QLineEdit.Password)
        self.password.findChild(QPushButton).setText("Göster")
        self.form.setEnabled(False)
        self.panel.switch.setEnabled(False)
        self.join.setEnabled(False)
        self.mode.setEnabled(False)
        self.kex_algo.setEnabled(False)
        self.show_warning("Bağlanıyor…")
        self.history, self.unread, self.drafts = defaultdict(list), defaultdict(int), {}
        self.pending, self.early = {}, {}
        # Sunucu veritabanındaki mesaj numaraları: geçmiş ile canlı mesaj çakışmasın.
        self.seen, self._history_id = set(), None
        self.online, self.target = set(), None
        self.server_mode, self.aes_key = "insecure", None
        self.selected_kex = self.kex_algo.currentText()
        self._pending_kex_id = self._pending_kex_key = None
        self.error.hide()
        self.groups.reset(host, port, self.me)
        self.files = Cards(self)
        self.connection = None
        self.events, self.commands = Queue(), Queue()
        Thread(target=network, args=(host,port,self.me,self.commands,self.events,password), daemon=True).start()
        self.poll.start()
        self.deadline.start()

    def _set_security_badge(self, text, secure=False):
        self.sec_badge.setText(text)
        self.sec_badge.setObjectName("secure" if secure else "alert")
        self.sec_badge.style().unpolish(self.sec_badge)
        self.sec_badge.style().polish(self.sec_badge)

    def show_error(self, message):
        self.error.setText(message)
        self.error.show()
        self.error_timer.start()

    def stop(self, reason=""):
        if self.groups.dialog_window:
            self.groups.dialog_window.reject()
        for timer in (self.poll,self.sync,self.deadline):
            timer.stop()
        if self.commands is not None:
            self.files.close()
            self.commands.put(None)
        self.commands = None
        self.connection = None
        self.aes_key = None
        self._pending_kex_id = self._pending_kex_key = None
        self.setCurrentIndex(0)
        self.form.setEnabled(True)
        self.panel.switch.setEnabled(True)
        self.join.setEnabled(True)
        self.mode.setEnabled(True)
        self.kex_algo.setEnabled(True)
        self.update_mode()
        if reason:
            self.show_warning(reason)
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
        keys = {k for k in keys if isinstance(k, str)}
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
        self.groups.refresh()
        group = self.groups.data.get(self.target)
        self.members.setVisible(bool(group))
        if group:
            users = group["members"]
            count = sum(u in self.online for u in users)
            self.title.setText(group["group_name"])
            self.members.setText(f"Üyeler ({len(users)})")
            self.info.setText(f"Senin dışında {count} kişi çevrim içi" if count
                              else "Diğer üyeler çevrim dışı. Mesajlar sunucuda saklanır.")
            online = bool(count)
        else:
            online = self.target in self.online
            self.title.setText(self.target or "Sohbet")
            status = "●  Çevrim içi" if online else "Çevrim dışı · mesajlar sunucuda saklanır"
            self.info.setText(status if self.target else "Bir kişi veya grup seç.")
        # Metin çevrim dışı alıcıya da gönderilir (sunucu saklar). PDF için alıcı bağlı olmalı.
        active = bool(self.target)
        self.pdf.setEnabled(online)
        self.input.setEnabled(active)
        self.submit.setEnabled(active)
        self.input.setPlaceholderText("Mesaj yaz…" if online else
                                      "Mesaj yaz… (bağlanınca iletilecek)" if active else "Bir sohbet seç…")

    def select(self, item, previous):
        if item:
            self.open_chat(item.data(Qt.UserRole))

    def open_chat(self, key):
        self.drafts[self.target] = self.input.text()
        self.target = key
        self.input.setText(self.drafts.get(key, ""))
        self.unread[key] = 0
        QTimer.singleShot(0, self.update_view)

    def update_view(self):
        self.refresh()
        self.render()
        self.input.setFocus()

    def render(self):
        area, col = box()
        # Önce pencereye bağla: stil (yazı tipi, iç boşluk) uygulanmadan ölçülen baloncuk
        # çok kısa kalır ve uzun sohbette yazı kırpılıp görünmez olur.
        self.scroll.setWidget(area)
        col.addStretch()
        if not self.target:
            col.addWidget(label("Mesaj göndermek için bir kişi veya grup seç.", "muted"), 0, Qt.AlignCenter)
            col.addStretch()
        elif not self.history[self.target]:
            hint = label("Henüz mesaj yok. İlk mesajı sen yaz.", "muted")
            col.addWidget(hint, 0, Qt.AlignCenter)
            col.addStretch()
        for sender, body, stamp, status in self.history[self.target]:
            mine = sender == self.me
            align = Qt.AlignRight if mine else Qt.AlignLeft
            if isinstance(body, Card):
                col.addWidget(self.pdf_card(body, f"{sender} · {stamp}" if isinstance(self.target, GroupKey) else stamp), 0, align)
                continue
            bubble = label(body, "mine" if mine else "theirs")
            bubble.setWordWrap(False)
            bubble.setParent(area)
            bubble.ensurePolished()
            bubble.setFixedWidth(min(self.input.fontMetrics().horizontalAdvance(body)+42, max(285,int(self.scroll.width()*.72))))
            bubble.setWordWrap(self.input.fontMetrics().horizontalAdvance(body)+42 > bubble.width())
            bubble.setMinimumHeight(bubble.heightForWidth(bubble.width()))
            bubble.setTextInteractionFlags(Qt.TextSelectableByMouse)
            col.addWidget(bubble,0,align)
            prefix = f"{sender}  ·  " if isinstance(self.target, GroupKey) else ""
            details = label(prefix + stamp + status, "muted")
            details.setWordWrap(False)
            details.setAlignment(align | Qt.AlignVCenter)
            col.addWidget(details, 0, align)
        QTimer.singleShot(0,self.bottom)

    def bottom(self):
        bar = self.scroll.verticalScrollBar()
        bar.setValue(bar.maximum())

    def choose_pdf(self):
        peer, connection = self.target, self.connection
        path, _ = QFileDialog.getOpenFileName(self, "PDF seç", "", "PDF (*.pdf *.PDF)")
        if not path or connection is not self.connection:
            return
        source = Path(path)
        try:
            size = source.stat().st_size
        except OSError:
            QMessageBox.warning(self, "PDF", "Dosya okunamadı.")
            return
        prompt = QMessageBox(self)
        prompt.setTextFormat(Qt.PlainText)
        prompt.setWindowTitle("PDF gönder")
        recipient = (self.groups.data[peer]["group_name"] + " grubundaki çevrim içi üyelere"
                     if isinstance(peer, GroupKey) else f"{peer} kişisine")
        prompt.setText(f"{source.name}\n{size_text(size)}\n\n{recipient} gönderilsin mi?")
        send = prompt.addButton("Gönder", QMessageBox.AcceptRole)
        prompt.addButton("Vazgeç", QMessageBox.RejectRole)
        prompt.exec()
        if prompt.clickedButton() == send and self.commands and connection is self.connection:
            card = Card(peer, source.name, size, source)
            self.record(peer, self.me, card)
            self.files.upload(card)

    def download_pdf(self, card):
        files = self.files
        dialog = QFileDialog(self, "PDF kaydet", "", "PDF (*.pdf)")
        dialog.setAcceptMode(QFileDialog.AcceptSave)
        dialog.setDefaultSuffix("pdf")
        dialog.selectFile(card.name)
        if dialog.exec() and self.commands and self.files is files:
            path = Path(dialog.selectedFiles()[0])
            if path.suffix.lower() != ".pdf":
                QMessageBox.warning(self, "PDF", "Dosya adı .pdf ile bitmeli.")
                return
            files.download(card, path)

    def pdf_card(self, card, stamp):
        panel, layout = box(name="card", margin=12)
        panel.setFixedWidth(310)
        head = QHBoxLayout()
        icon = label("PDF")
        icon.setStyleSheet("background:#c33950;color:white;font-weight:bold;border-radius:6px;padding:7px")
        icon.setFixedSize(51, 44)
        head.addWidget(icon)
        title = label()
        title.setToolTip(card.name)
        title.setText(title.fontMetrics().elidedText(card.name, Qt.ElideMiddle, 214))
        head.addWidget(title, 1)
        layout.addLayout(head)
        meta = label("", "muted")
        layout.addWidget(meta)
        bar = QProgressBar()
        bar.setTextVisible(False)
        bar.setFixedHeight(6)
        bar.setStyleSheet("QProgressBar{background:#eeecff;border:0} QProgressBar::chunk{background:#5548d9}")
        layout.addWidget(bar)
        actions = QHBoxLayout()
        layout.addLayout(actions)
        if card.source:
            retry = button("Tekrar gönder", lambda: self.files.upload(card), "soft")
            actions.addWidget(retry)
        else:
            def open_pdf():
                if not card.saved or not card.saved.is_file():
                    card.saved = None
                    card.update("Dosya bulunamadı. Yeniden indir.")
                elif not QDesktopServices.openUrl(QUrl.fromLocalFile(str(card.saved))):
                    QMessageBox.warning(self, "PDF", "PDF görüntüleyici açılamadı.")
            download = button("İndir", lambda: self.download_pdf(card), "soft")
            launch = button("Aç", open_pdf, "soft")
            actions.addWidget(download)
            actions.addWidget(launch)

        def refresh():
            busy = card.status in (SENDING, DOWNLOADING)
            state = card.status + (f" %{card.percent}" if busy else "")
            meta.setText("  ·  ".join(filter(None, [size_text(card.size), stamp, state])))
            bar.setVisible(busy)
            bar.setValue(card.percent)
            if card.source:
                retry.setVisible(card.failed)
            else:
                download.setEnabled(not busy)
                launch.setEnabled(bool(card.saved) and not busy)
        link = card.changed.connect(refresh)
        panel.destroyed.connect(lambda: QObject.disconnect(link))
        refresh()
        return panel

    def record(self, peer, sender, body, stamp=None):
        entry = [sender, body, stamp or strftime("%H:%M"), ""]
        self.history[peer].append(entry)
        if isinstance(peer, GroupKey):
            if isinstance(body, Card):
                if sender != self.me:
                    self.groups.save(peer, [sender, f"PDF · {body.name} (önceki oturum)", entry[2], ""])
            else:
                self.groups.save(peer, entry)
        if peer == self.target:
            self.render()
        elif sender != self.me:
            self.unread[peer] += 1
            self.refresh()
        return entry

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
        stored = header.get("stored_for", [])
        ok = header["type"] == M.ACK and header.get("status") == "OK"
        if ok and header.get("message_id") is not None:
            self.seen.add(header["message_id"])
        if isinstance(key, GroupKey):
            if ok and header.get("group_id") == key.id and (recipients or stored):
                parts = [f"{len(recipients)} kişiye iletildi"] if recipients else []
                if stored:
                    parts.append(f"{len(stored)} kişi için saklandı")
                entry[3] = "  ·  " + ", ".join(parts)
                self.groups.save(key, entry)
            else:
                entry[3] = "  ·  Gönderilemedi"
                self.show_error(header.get("detail", "Mesaj gruba iletilemedi."))
        elif ok and recipients == [key]:
            entry[3] = "  ·  İletildi"
        elif ok and stored == [key]:
            entry[3] = "  ·  Çevrim dışı, sunucuda saklandı"
        else:
            entry[3] = "  ·  Gönderilemedi"
            if not ok:
                self.show_error(header.get("detail", "Mesaj iletilemedi."))
        if key == self.target:
            self.render()

    def receive_text(self, h, payload):
        # Üyelik listesi gelmeden ulaşan mesajları doğrulama sonrasına bırak.
        if h["type"] == M.GROUP_TEXT and self.groups.waiting is not None:
            self.groups.waiting.append((h, payload))
            return
        group_key = None
        if h["type"] == M.GROUP_TEXT:
            group_key = GroupKey(h.get("group_id"))
            group = self.groups.data.get(group_key)
            if not group or h.get("sender") not in group["members"]:
                return
        elif not addressed_to(h, self.me):
            return
        sender = h["sender"]
        if self.aes_key is not None:
            if h.get("mode") != "SECURE":
                return
            try:
                payload = decrypt_frame_payload(self.aes_key, h, payload)
                verify(h, payload)
            except ValueError as exc:
                self.show_error(str(exc))
                return
            except SecurityError:
                self.show_error("Mesaj çözülemedi.")
                return
        elif h.get("mode") == "SECURE":
            return
        message_id = h.get("message_id")
        if message_id is not None:
            if message_id in self.seen:
                return
            self.seen.add(message_id)
        if group_key:
            self.record(group_key, sender, payload.decode("utf8", "replace"))
        elif "halka_pdf" in h:
            if self.aes_key is not None:
                try:
                    fields = json.loads(payload)
                except (ValueError, RecursionError):
                    return
                if not isinstance(fields, dict):
                    return
                h = dict(fields, sender=sender)
                if "halka_pdf" not in h:
                    return
            self.files.packet(h)
        else:
            self.record(sender, sender, payload.decode("utf8", "replace"))

    def request_history(self):
        """Sunucu veritabanındaki son mesajları ve çevrim dışıyken gelenleri iste."""
        self._history_id = uuid4().hex
        self.commands.put(GroupRequest(M.HISTORY, self._history_id, {}))

    def receive_history(self, h, payload):
        if h["type"] != M.ACK:
            self.show_error(h.get("detail", "Mesaj geçmişi alınamadı."))
            return
        try:
            if self.aes_key is not None:
                if h.get("mode") != "SECURE":
                    return
                payload = decrypt_frame_payload(self.aes_key, h, payload)
            messages = json.loads(payload)["messages"]
        except (SecurityError, ValueError, KeyError, TypeError):
            self.show_error("Mesaj geçmişi çözülemedi.")
            return
        direct = defaultdict(list)
        latest = None
        for m in messages:
            if not isinstance(m, dict) or m.get("id") in self.seen:
                continue
            sender, body, chat = m.get("sender"), m.get("body"), m.get("chat")
            if not all(isinstance(x, str) for x in (sender, body, chat)):
                continue
            if self.aes_key is not None:
                try:
                    verify_history(m, self.me)
                except (KeyError, ValueError):
                    continue
            self.seen.add(m.get("id"))
            stamp = history_stamp(m.get("created_at"))
            if m.get("is_group"):
                # Okunmuş grup mesajları zaten yerel grup geçmişinde. Yalnız yenileri ekle.
                key = GroupKey(chat)
                group = self.groups.data.get(key)
                if m.get("unread") and group and sender in group["members"]:
                    self.record(key, sender, body, stamp)
            elif is_peer(chat):
                status = "  ·  Çevrim dışıyken geldi" if m.get("unread") else ""
                direct[chat].append([sender, body, stamp, status])
                latest = chat
                if m.get("unread") and sender != self.me and chat != self.target:
                    self.unread[chat] += 1
        for peer, entries in direct.items():
            self.history[peer][:0] = entries
        if self.target is None and latest is not None:
            # Tekrar girişte geçmiş boş ekranın arkasında kalmasın: son sohbeti aç.
            self.open_chat(latest)
        elif self.target in direct:
            self.update_view()
        else:
            self.refresh()
        count = sum(1 for m in messages if isinstance(m, dict) and m.get("unread"))
        if count:
            self.show_error(f"Çevrim dışıyken {count} yeni mesaj geldi.")

    def receive(self):
        self.files.expire()
        for _ in range(50):
            try:
                kind, data = self.events.get_nowait()
            except Empty:
                return
            if kind == "login_error":
                return self.stop(data)
            if kind == "disconnect":
                return self.stop("Bağlantı kesildi. " + data)
            if kind == "connected":
                self.connection = data
                continue
            if kind == "upload":
                self.files.progress(*data)
                continue
            if kind == "served":
                self.files.serving.discard(data)
                continue
            if kind == "saving":
                card, percent = data
                card.update(DOWNLOADING, percent)
                continue
            if kind == "saved":
                card, path = data
                card.inbox = None
                if path:
                    card.saved = path
                    card.update("İndirildi")
                else:
                    card.update("İndirme başarısız. Tekrar dene.")
                continue
            if kind == "group_history":
                key, entries = data
                self.history[key][:0] = entries
                if key == self.target:
                    self.render()
                continue
            if kind == "history_error":
                self.show_error("Grup geçmişine erişilemedi. Yeni mesajlar kaydedilemeyebilir.")
                continue
            if kind == "sent":
                mid,key,entry = data
                self.pending[mid] = (key,entry)
                if mid in self.early:
                    self.confirm(mid,self.early.pop(mid))
                continue
            h, payload = data
            action = h.get("action")
            if self._history_id is not None and h.get("msg_id") == self._history_id:
                self._history_id = None
                self.receive_history(h, payload)
                continue
            if self.groups.handle(h):
                continue
            if h["type"] in (M.GROUP_FILE_START, M.GROUP_FILE_CHUNK, M.GROUP_FILE_END):
                self.files.group_packet(h, payload)
            elif h["type"] in (M.TEXT, M.GROUP_TEXT):
                self.receive_text(h, payload)
            elif h["type"] == M.KEY_EXCHANGE_CHALLENGE:
                if h.get("msg_id") != self._pending_kex_id or not self.connection:
                    continue
                try:
                    aes_key, finish_fields = process_key_exchange_challenge(h, algorithm=self.selected_kex)
                except SecurityError as exc:
                    return self.stop(exc.detail)
                self._pending_kex_key = aes_key
                self.connection.send(M.KEY_EXCHANGE_FINISH, msg_id=self._pending_kex_id, **finish_fields)
            elif h["type"] in (M.ACK, M.ERROR) and self.files.reply(h):
                continue
            elif h["type"] == M.ERROR and not self.sync.isActive():
                return self.stop(h.get("detail","Kullanıcı adı kabul edilmedi."))
            elif h["type"] == M.ACK and action == "KEY_EXCHANGE":
                if h.get("msg_id") != self._pending_kex_id or self._pending_kex_key is None:
                    continue
                self.aes_key = self._pending_kex_key
                self._pending_kex_key = None
                algo = h.get("algorithm", self.selected_kex)
                self._set_security_badge(f"Şifreli · {algo} · AES-128", secure=True)
                self.deadline.stop()
                self.account.setText(f"●  {self.me}   ·   {algo}")
                self.setCurrentIndex(1)
                self.sync.start()
                self.groups.request(M.LIST_GROUPS)
                self.request_history()
                self.update_view()
            elif h["type"] == M.ACK and action in (M.LOGIN,M.REGISTER,M.LIST_CLIENTS):
                self.online = set(h["connected_clients"]) - {self.me} - RESERVED
                if action in (M.LOGIN, M.REGISTER):
                    self.me = h["client_id"]
                    self.online.discard(self.me)
                    self.groups.reset(self.host.text().strip(), int(self.port.text()), self.me)
                    self.server_mode = h.get("mode")
                    if self.server_mode != self.mode.currentData():
                        return self.stop("Seçilen mod sunucu moduyla uyuşmuyor. Bağlantı kesildi.")
                    if self.server_mode == "secure":
                        self.show_warning(f"Anahtar dağıtımı yapılıyor ({self.selected_kex})…")
                        self._pending_kex_id = self.connection.send(M.KEY_EXCHANGE_INIT, algorithm=self.selected_kex)
                    else:
                        self._set_security_badge("Şifreleme kapalı", secure=False)
                        self.deadline.stop()
                        self.account.setText("●  " + self.me + "   ·   Bağlı")
                        self.setCurrentIndex(1)
                        self.sync.start()
                        self.groups.request(M.LIST_GROUPS)
                        self.request_history()
                        self.update_view()
                else:
                    self.refresh()
            elif action in (M.TEXT, M.GROUP_TEXT) or h["type"] == M.ERROR:
                self.confirm(h.get("msg_id"),h)

if __name__ == "__main__":
    app = QApplication(sys.argv)
    window = Client()
    window.show()
    sys.exit(app.exec())
