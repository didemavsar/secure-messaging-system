"""Grup görünümü, protokol istekleri ve oturumlar arası yerel geçmiş."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import sqlite3
from uuid import uuid4

from cryptography.fernet import Fernet, InvalidToken
from PySide6.QtCore import QEvent, Qt, QSize, QStandardPaths
from PySide6.QtWidgets import (QStyledItemDelegate, QDialog, QHBoxLayout, QLabel, QLineEdit,
    QListWidget, QListWidgetItem, QPushButton, QVBoxLayout, QWidget)
from server.protocol import MessageType as M


@dataclass(frozen=True)
class GroupKey:
    """Kullanıcı adı ile aynı olan grup kimliklerini ayırır."""
    id: str


@dataclass
class GroupRequest:
    action: str
    mid: str
    fields: dict


@dataclass
class HistoryJob:
    key: GroupKey
    scope: str
    entry: list | None = None


class GroupHistory:
    """Yalnız ağ iş parçacığı kullanır. Anahtar işletim sistemi hesabına özeldir."""
    def __init__(self):
        self.db = None

    def open(self):
        folder = Path(QStandardPaths.writableLocation(QStandardPaths.AppLocalDataLocation)) / "Halka"
        folder.mkdir(mode=0o700, parents=True, exist_ok=True)
        key = folder / "groups.key"
        db = sqlite3.connect(folder / "groups.sqlite3")
        try:
            # Aynı anda bağlanan istemciler yarım yazılmış bir anahtar okumamalı.
            db.execute("BEGIN IMMEDIATE")
            db.execute("CREATE TABLE IF NOT EXISTS messages (scope TEXT, content BLOB)")
            db.execute("CREATE INDEX IF NOT EXISTS by_scope ON messages(scope)")
            if not key.exists():
                if db.execute("SELECT 1 FROM messages LIMIT 1").fetchone():
                    raise ValueError("Geçmiş anahtarı eksik.")
                with os.fdopen(os.open(key, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as stream:
                    stream.write(Fernet.generate_key())
            self.cipher = Fernet(key.read_bytes())
            db.commit()
        except Exception:
            db.close()
            raise
        self.db = db

    def run(self, job, events):
        try:
            if self.db is None:
                self.open()
            if job.entry is None:
                rows = self.db.execute("SELECT content FROM messages WHERE scope=? ORDER BY rowid",
                                       (job.scope,))
                entries = [json.loads(self.cipher.decrypt(row[0])) for row in rows]
                events.put(("group_history", (job.key, entries)))
            else:
                data = self.cipher.encrypt(json.dumps(job.entry).encode())
                with self.db:
                    self.db.execute("INSERT INTO messages VALUES (?, ?)", (job.scope, data))
        except (sqlite3.Error, OSError, InvalidToken, ValueError):
            events.put(("history_error", None))

    def close(self):
        if self.db is not None:
            self.db.close()


class MemberDelegate(QStyledItemDelegate):
    def initStyleOption(self, option, index):
        super().initStyleOption(option, index)
        if not index.flags() & Qt.ItemIsUserCheckable:
            option.text = ""  # Üye adını rol satırı gösterir.

    def editorEvent(self, event, model, option, index):
        if (event.type() == QEvent.MouseButtonRelease and event.button() == Qt.LeftButton
                and index.flags() & Qt.ItemIsUserCheckable):
            state = Qt.Unchecked if Qt.CheckState(index.data(Qt.CheckStateRole)) == Qt.Checked else Qt.Checked
            return model.setData(index, state.value, Qt.CheckStateRole)
        return super().editorEvent(event, model, option, index)


class GroupDialog(QDialog):
    def __init__(self, parent, online, group=None):
        super().__init__(parent)
        self.setWindowTitle("Grup üyeleri" if group else "Grup oluştur")
        self.resize(490 if group else 365, 425)
        self.group_id = group["group_id"] if group else None
        layout = QVBoxLayout(self)
        self.name = QLineEdit()
        self.name.setMaxLength(60)
        self.name.setPlaceholderText("Grup adı")
        layout.addWidget(self.name)
        self.users = QListWidget()
        self.users.setItemDelegate(MemberDelegate(self.users))
        members = group["members"] if group else []
        if group:
            self.name.setText(group["group_name"])
            self.name.setReadOnly(True)
        layout.addWidget(QLabel("Grup üyeleri ve eklenebilecek kişiler" if group else
                                "Sen zaten üyesin. Bir kişi seçmen yeterli."))
        layout.addWidget(self.users)
        for user in list(members) + sorted(online.difference(members), key=str.casefold):
            item = QListWidgetItem(user)
            item.setData(Qt.UserRole, user)
            if user in members:
                item.setFlags(Qt.ItemIsEnabled)
            else:
                item.setCheckState(Qt.Checked if not group and len(online) == 1 else Qt.Unchecked)
            item.setSizeHint(QSize(0, 38))
            self.users.addItem(item)
            if user in members:
                self.show_role(item, group)
        if not online.difference(members):
            layout.addWidget(QLabel("Eklenebilecek çevrim içi kullanıcı yok."))
        buttons = QHBoxLayout()
        layout.addLayout(buttons)
        cancel = QPushButton("Kapat" if group else "Vazgeç")
        cancel.setObjectName("soft")
        cancel.clicked.connect(self.reject)
        buttons.addWidget(cancel)
        self.submit = QPushButton("Üye ekle" if group else "Oluştur")
        self.submit.setDefault(True)
        self.submit.clicked.connect(self.accept)
        buttons.addWidget(self.submit)
        self.name.textChanged.connect(self.validate)
        self.users.itemChanged.connect(self.validate)
        self.validate()

    def show_role(self, item, group):
        panel = self.parentWidget()
        user = item.data(Qt.UserRole)
        admins = group.get("admins", [group["creator"]])
        admin = user in admins
        row = QWidget()
        layout = QHBoxLayout(row)
        layout.setContentsMargins(8, 2, 6, 2)
        name = QLabel(user)
        name.setTextFormat(Qt.PlainText)
        name.setMinimumWidth(0)
        layout.addWidget(name, 1)
        badge = QLabel("Yönetici" if admin else "Üye")
        colors = "color:#5636bf;background:#ede8ff" if admin else "color:#175795;background:#e1f1ff"
        badge.setStyleSheet(colors + ";border-radius:8px;padding:3px 8px")
        layout.addWidget(badge)
        if panel.client.me in admins and "admins" in group:
            button = QPushButton("Yetkiyi kaldır" if admin else "Yönetici yap")
            button.setAutoDefault(False)
            button.setStyleSheet("padding:4px 9px;font-size:13px")
            if admin and len(admins) == 1:
                button.setEnabled(False)
                button.setToolTip("Önce başka bir yönetici atayın.")
            button.clicked.connect(lambda: panel.request(
                M.SET_ADMIN, group_id=self.group_id, member_id=user, enabled=not admin))
            layout.addWidget(button)
        item.setSizeHint(QSize(0, max(44, row.sizeHint().height())))
        self.users.setItemWidget(item, row)

    def selected(self):
        items = (self.users.item(i) for i in range(self.users.count()))
        return [item.data(Qt.UserRole) for item in items if item.checkState() == Qt.Checked]

    def validate(self):
        self.submit.setEnabled(bool(self.name.text().strip() and self.selected()))


class GroupPanel(QWidget):
    def __init__(self, client):
        super().__init__()
        self.client = client
        layout = QVBoxLayout(self)
        layout.setContentsMargins(0, 0, 0, 0)
        title = QLabel("Gruplar")
        title.setObjectName("title")
        layout.addWidget(title)
        self.list = QListWidget()
        self.list.setMinimumHeight(48)
        self.list.currentItemChanged.connect(client.select)
        layout.addWidget(self.list, 1)
        self.create = QPushButton("+  Grup oluştur")
        self.create.setObjectName("soft")
        self.create.clicked.connect(lambda: self.dialog())
        layout.addWidget(self.create)
        self.dialog_window = None

    def reset(self, host, port, username):
        scope = host.casefold() if self.client.mode.currentData() == "secure" else "demo:" + host.casefold()
        self.account = (scope, port, username)
        self.data, self.scopes, self.pending = {}, {}, {}
        self.waiting = []
        self.list.clear()
        self.create.setEnabled(True)

    def dialog(self, key=None):
        dialog = GroupDialog(self, self.client.online, self.data.get(key))
        self.dialog_window = dialog
        dialog.setAttribute(Qt.WA_DeleteOnClose)
        dialog.setWindowModality(Qt.WindowModal)
        def submit():
            members = dialog.selected()
            if key is None:
                self.create.setEnabled(False)
                self.request(M.CREATE_GROUP, members, group_name=dialog.name.text().strip())
            else:
                self.add_members(key, members)
        dialog.accepted.connect(submit)
        dialog.finished.connect(self.clear_dialog)
        dialog.open()

    def clear_dialog(self):
        self.dialog_window = None

    def add_members(self, key, members):
        for user in members:
            self.request(M.ADD_MEMBER, group_id=key.id, member_id=user)

    def request(self, action, members=None, **fields):
        mid = uuid4().hex
        self.pending[mid] = (action, members)
        self.client.commands.put(GroupRequest(action, mid, fields))

    def update_group(self, group):
        c = self.client
        if c.me not in group["members"]:
            return
        key = GroupKey(group["group_id"])
        if key not in self.data:
            identity = [*self.account, c.server_mode, key.id, group["created_at"],
                        group["creator"], group["group_name"]]
            self.scopes[key] = hashlib.sha256(json.dumps(identity).encode()).hexdigest()
            c.commands.put(HistoryJob(key, self.scopes[key]))
        elif group.get("revision", len(group["members"])) < self.data[key].get("revision", len(self.data[key]["members"])):
            return key  # Gecikmiş bildirimi yoksay.
        self.data[key] = group
        dialog = self.dialog_window
        if dialog and dialog.group_id == key.id:
            for i in range(dialog.users.count()):
                item = dialog.users.item(i)
                if item.data(Qt.UserRole) in group["members"]:
                    item.setData(Qt.CheckStateRole, None)
                    item.setFlags(Qt.ItemIsEnabled)
                    dialog.show_role(item, group)
        return key

    def save(self, key, entry):
        self.client.commands.put(HistoryJob(key, self.scopes[key], entry.copy()))

    def handle(self, h):
        if h["type"] == M.GROUP_NOTIFY:
            self.update_group(h)
        elif h["type"] in (M.ACK, M.ERROR) and h.get("msg_id") in self.pending:
            action, members = self.pending.pop(h["msg_id"])
            if action == M.CREATE_GROUP:
                self.create.setEnabled(True)
            if h["type"] == M.ERROR:
                if action == M.LIST_GROUPS:
                    self.waiting = None
                self.client.show_error(h.get("detail", "Grup işlemi başarısız."))
                return True
            if action == M.LIST_GROUPS:
                for group in h["groups"]:
                    self.update_group(group)
                waiting, self.waiting = self.waiting, None
                for header, payload in waiting or ():
                    self.client.receive_text(header, payload)
            else:
                key = self.update_group(h)
                if key and action == M.CREATE_GROUP:
                    self.add_members(key, members)
                    self.client.open_chat(key)
        else:
            return False
        self.client.refresh()
        return True

    def refresh(self):
        self.list.blockSignals(True)
        self.list.setCurrentRow(-1)
        for index, (key, group) in enumerate(self.data.items()):
            count = self.client.unread[key]
            name = group["group_name"]
            item = self.list.item(index)
            if item is None:
                item = QListWidgetItem(self.list)
                item.setData(Qt.UserRole, key)
                item.setToolTip(name)
                item.setSizeHint(QSize(0, 42))
            item.setText(name + (f"  ({count})" if count else ""))
            if self.client.target == key:
                self.list.setCurrentItem(item)
        self.list.blockSignals(False)
