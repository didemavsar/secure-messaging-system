import os
import tempfile
import time
import unittest
from tests.auth_helpers import setup_tls
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtTest import QTest
from PySide6.QtCore import Qt, QPoint
from PySide6.QtWidgets import QLabel, QApplication, QPushButton, QFileDialog, QMessageBox
from server.config import ServerConfig
from server.relay_server import RelayServer
from .pdf_cards import send_packet
from server.protocol import MessageType as M
from .gui import Client


class GuiTest(unittest.TestCase):
    def wait_for(self, check):
        limit = time.monotonic() + 6
        while not check():
            self.app.processEvents()
            time.sleep(.01)
            self.assertLess(time.monotonic(), limit, [w.warning.text() for w in self.windows])

    def test_register_login_logout(self):
        self.setup_clients("secure", ())
        window = Client()
        self.windows.append(window)
        self.addCleanup(window.close)
        window.port.setText(str(self.server.port))
        window.panel.switch.click()
        self.wait_for(lambda: window.register and window.form.isEnabled())
        window.user.setText("Ada")
        window.password.setText("test123")
        window.repeat.setText("wrong")
        window.join.click()
        self.assertEqual(window.warning.text(), "Şifreler eşleşmiyor.")
        window.repeat.setText("test123")
        with patch.object(QMessageBox, "information"):
            window.join.click()
        self.wait_for(lambda: not window.register and window.form.isEnabled())
        self.assertEqual(self.server.connected_client_ids(), [])
        window.password.setText("wrong")
        window.join.click()
        self.wait_for(lambda: window.warning.text() == "Kullanıcı adı veya şifre hatalı")
        self.assertEqual(window.currentIndex(), 0)
        window.password.setText("test123")
        window.join.click()
        self.wait_for(lambda: window.currentIndex() == 1)
        window.stop()
        self.wait_for(lambda: not self.server.connected_client_ids())
        self.assertEqual(window.currentIndex(), 0)
        self.assertIsNone(window.aes_key)

    def test_client_chooses_mode(self):
        """Sunucu iki modu birden açar. Modu istemci giriş ekranında seçer."""
        self.app = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        location = patch("client.group_chat.QStandardPaths.writableLocation", return_value=str(root))
        location.start()
        self.addCleanup(location.stop)
        setup_tls(self)
        demo = RelayServer(ServerConfig(mode="insecure", host="127.0.0.1", port=0,
                                        received_dir=root / "demo"))
        server = self.server = RelayServer(ServerConfig(mode="secure", host="127.0.0.1", port=0,
                                                        received_dir=root / "server"), demo=demo)
        server.users.register_user("Ada", "test123")
        server.start()
        self.addCleanup(server.stop)
        self.windows = []
        a = self.connect_client("Ada", "secure")
        b = self.connect_client("Ece", "insecure")
        c = self.connect_client("Zeynep", "insecure")
        self.assertEqual(server.connected_client_ids(), ["Ada"])
        self.assertEqual(demo.connected_client_ids(), ["Ece", "Zeynep"])
        b.commands.put("list")
        self.wait_for(lambda: "Zeynep" in b.online)
        b.open_chat("Zeynep")
        self.wait_for(b.submit.isEnabled)
        b.input.setText("Demo mesajı")
        b.submit.click()
        self.wait_for(lambda: c.history["Ece"])
        self.assertEqual(c.history["Ece"][0][1], "Demo mesajı")
        # Güvenli ve demo kullanıcıları birbirini görmez.
        self.assertNotIn("Ada", b.online)
        self.assertFalse(a.online)

    def test_private_delivery(self):
        self.check_delivery("insecure")

    def test_secure_delivery(self):
        self.check_delivery("secure")

    def test_two_members(self):
        self.setup_clients("secure", ("Ada", "Ece"))
        a, b = self.windows
        a.commands.put("list")
        self.wait_for(lambda: a.online == {"Ece"})
        a.groups.create.click()
        dialog = a.groups.dialog_window
        dialog.name.setText("İkili")
        dialog.submit.click()
        self.wait_for(lambda: all(any(g["members"] == ["Ada", "Ece"]
                                      for g in w.groups.data.values()) for w in (a, b)))

    def test_groups_secure(self):
        self.check_groups("secure")

    def test_groups_insecure(self):
        self.check_groups("insecure")

    def test_offline_history_insecure(self):
        self.check_offline_history("insecure")

    def test_offline_history_secure(self):
        self.check_offline_history("secure")

    def check_offline_history(self, mode):
        self.setup_clients(mode, ("Ada", "Ece"))
        a, b = self.windows
        a.commands.put("list")
        self.wait_for(lambda: a.people.count() == 1)
        a.people.setCurrentRow(0)
        self.wait_for(a.submit.isEnabled)
        a.input.setText("Görüşürüz")
        a.submit.click()
        self.wait_for(lambda: "İletildi" in a.history["Ece"][-1][3])
        b.close()
        self.wait_for(lambda: "Ece" not in self.server.connected_client_ids())
        a.commands.put("list")
        self.wait_for(lambda: "Ece" not in a.online)
        # Alıcı çevrim dışıyken yazmak mümkün, PDF değil.
        self.assertTrue(a.submit.isEnabled())
        self.assertFalse(a.pdf.isEnabled())
        for i in range(12):
            a.input.setText(f"çevrim dışı {i}")
            a.submit.click()
        self.wait_for(lambda: all("saklandı" in e[3] for e in a.history["Ece"][1:]))
        new = self.connect_client("Ece", mode)
        self.wait_for(lambda: len(new.history["Ada"]) == 13)
        bodies = [entry[1] for entry in new.history["Ada"]]
        self.assertEqual(bodies, ["Görüşürüz"] + [f"çevrim dışı {i}" for i in range(12)])
        self.assertEqual(new.history["Ada"][0][0], "Ada")
        self.assertIn("Çevrim dışıyken", new.history["Ada"][-1][3])
        # Sohbet seçili değilken gelen geçmiş, son sohbeti kendiliğinden açar.
        self.assertEqual(new.target, "Ada")
        self.wait_for(lambda: "çevrim dışı 11" in
                      [x.text() for x in new.scroll.widget().findChildren(QLabel)])
        self.assertEqual(new.unread["Ada"], 0)
        # Gönderen de bağlantıyı kesip aynı pencereden girince sohbeti görür.
        a.stop()
        self.wait_for(lambda: "Ada" not in self.server.connected_client_ids())
        self.assertEqual(a.currentIndex(), 0)
        self.assertFalse(a.password.text())
        if mode == "secure":
            a.password.setText("test123")
        a.join.click()
        self.wait_for(lambda: a.target == "Ece" and "çevrim dışı 11" in
                      [x.text() for x in a.scroll.widget().findChildren(QLabel)])
        # 13 mesajdan yalnız son 10'u sunucuda kalmıştır.
        self.assertEqual([e[1] for e in a.history["Ece"]], [f"çevrim dışı {i}" for i in range(2, 12)])

    def check_groups(self, mode):
        root = self.setup_clients(mode, ("Ada", "Ece", "Zeynep", "Umut"))
        a, b, c, outsider = self.windows
        for window in self.windows:
            window.commands.put("list")
        self.wait_for(lambda: all(w.people.count() == 3 for w in self.windows))
        a.groups.create.click()
        dialog = a.groups.dialog_window
        self.assertFalse(dialog.submit.isEnabled())
        dialog.name.setText("Proje")
        for index in range(dialog.users.count()):
            item = dialog.users.item(index)
            if item.text() in ("Ece", "Zeynep"):
                rect = dialog.users.visualItemRect(item)
                for x, checked in [(42, True), (rect.right()-5, False), (12, True)]:
                    QTest.mouseClick(dialog.users.viewport(), Qt.LeftButton,
                                     pos=QPoint(x, rect.center().y()))
                    self.assertEqual(item.checkState(), Qt.Checked if checked else Qt.Unchecked)
        dialog.submit.click()
        self.wait_for(lambda: all(w.groups.list.count() == 1 for w in (a,b,c)))
        self.wait_for(lambda: all(len(next(iter(w.groups.data.values()))["members"]) == 3
                                  for w in (a,b,c)))
        key = a.target
        for w in (b,c):
            w.groups.list.setCurrentRow(0)
        self.wait_for(lambda: all(w.submit.isEnabled() for w in (a,b,c)))
        self.assertTrue(a.pdf.isEnabled())
        a.members.click()
        members = a.groups.dialog_window
        self.assertTrue(members.users.item(0).text().startswith("Ada"))
        def role_button():
            return members.users.itemWidget(members.users.item(1)).findChild(QPushButton)
        self.assertFalse(members.users.itemWidget(members.users.item(0)).findChild(QPushButton).isEnabled())
        role_button().click()
        self.wait_for(lambda: all(len(w.groups.data[key]["admins"]) == 2 for w in (a,b,c)))
        role_button().click()
        self.wait_for(lambda: all(w.groups.data[key]["admins"] == ["Ada"] for w in (a,b,c)))
        members.reject()
        for w, body in [(a,"Merhaba grup"), (b,"Selam")]:
            w.input.setText(body)
            w.submit.click()
            self.wait_for(lambda: all(x.history[key] and x.history[key][-1][1] == body
                                      for x in (a,b,c)) and "iletildi" in w.history[key][-1][3])
        labels = [x.text() for x in c.scroll.widget().findChildren(QLabel)]
        self.assertTrue(any("Ada" in t and ":" in t for t in labels))
        path = root / "grup.pdf"
        data = b"%PDF-1.4\n" + b"x" * 70000 + b"\n%%EOF"
        path.write_bytes(data)
        def accept(box):
            next(btn for btn in box.buttons() if btn.text() == "Gönder").click()
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(path), "")), patch.object(QMessageBox, "exec", accept):
            a.pdf.click()
        self.wait_for(lambda: all(hasattr(w.history[key][-1][1], "cached") for w in (b, c)))
        self.wait_for(lambda: a.history[key][-1][1].status == "2 kişiye iletildi")
        for w in (b, c):
            card = w.history[key][-1][1]
            dest = root / (w.me + ".pdf")
            w.files.download(card, dest)
            self.wait_for(lambda: card.saved == dest)
            self.assertEqual(dest.read_bytes(), data)
        self.assertFalse(outsider.groups.data)
        self.assertFalse(outsider.history.get(key))
        c.people.setCurrentRow(0)
        self.wait_for(lambda: c.target == "Ada" and c.pdf.isEnabled())
        self.assertFalse(c.history["Ada"])
        old = c.history[key].copy()
        old[-1] = ["Ada", "PDF · grup.pdf (önceki oturum)", old[-1][2], ""]
        c.close()
        self.wait_for(lambda: "Zeynep" not in self.server.connected_client_ids())
        new = self.connect_client("Zeynep", mode)
        self.wait_for(lambda: new.groups.list.count() == 1)
        new.groups.list.setCurrentRow(0)
        self.wait_for(lambda: new.history[key] == old)
        self.assertEqual(new.target, key)
        a.members.click()
        dialog = a.groups.dialog_window
        candidate = dialog.users.item(dialog.users.count() - 1)
        self.assertEqual(candidate.text(), "Umut")
        candidate.setCheckState(Qt.Checked)
        dialog.submit.click()
        self.wait_for(lambda: key in outsider.groups.data and
                      "Umut" in new.groups.data[key]["members"])
        self.assertFalse(outsider.history.get(key))
        a.groups.create.click()
        duplicate = a.groups.dialog_window
        duplicate.name.setText("Proje")
        duplicate.users.item(0).setCheckState(Qt.Checked)
        duplicate.submit.click()
        self.wait_for(lambda: "zaten" in a.error.text())
        self.assertTrue(a.groups.create.isEnabled())
        self.assertEqual(a.groups.list.count(), 1)
        self.assertNotIn(b"Merhaba grup", (root / "Halka" / "groups.sqlite3").read_bytes())

    def setup_clients(self, mode, names):
        self.app = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        location = patch("client.group_chat.QStandardPaths.writableLocation", return_value=str(root))
        location.start()
        self.addCleanup(location.stop)
        setup_tls(self)
        server = self.server = RelayServer(ServerConfig(mode=mode,
            host="127.0.0.1", port=0, received_dir=root / "server"))
        if mode == "secure":
            for name in names:
                server.users.register_user(name, "test123")
        server.start()
        self.addCleanup(server.stop)
        self.windows = []
        for name in names:
            self.connect_client(name, mode)
        return root

    def connect_client(self, name, mode):
        window = Client()
        self.windows.append(window)
        self.addCleanup(window.close)
        window.user.setText(name)
        window.password.setText("test123")
        window.mode.setCurrentIndex(window.mode.findData(mode))
        self.assertEqual(window.kex_algo.isHidden(), mode == "insecure")
        window.port.setText(str(self.server.port))
        window.join.click()
        self.wait_for(lambda: window.currentIndex() == 1)
        self.assertEqual(window.aes_key is not None, mode == "secure")
        return window

    def check_delivery(self, mode):
        root = self.setup_clients(mode, ("Ada", "Ece", "Zeynep"))
        a, b, c = self.windows
        a.commands.put("list")
        self.wait_for(lambda: a.people.count() == 2)
        self.assertFalse(a.submit.isEnabled() or a.pdf.isEnabled())
        for target in (None, "", "auto", "other"):
            for action in (M.TEXT, M.FILE_START, M.FILE_CHUNK, M.FILE_END, M.PDF):
                with self.assertRaises(ValueError):
                    a.connection.send(action, target=target)
        a.people.setCurrentRow(0)
        self.wait_for(a.submit.isEnabled)
        self.assertEqual(a.target, "Ece")
        a.input.setText("Merhaba")
        a.submit.click()
        self.wait_for(lambda: b.history["Ada"] and "İletildi" in a.history["Ece"][0][3])
        self.assertEqual(b.history["Ada"][0][1], "Merhaba")
        path = root / "ders notu.pdf"
        data = b"%PDF-1.4\n" + b"x" * 140000 + b"\n%%EOF"
        path.write_bytes(b"invalid")
        def accept(box):
            next(btn for btn in box.buttons() if btn.text() == "Gönder").click()

        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(path), "")), \
                patch.object(QMessageBox, "exec", accept):
            a.pdf.click()
        outgoing = a.history["Ece"][1][1]
        self.wait_for(lambda: outgoing.failed)
        path.write_bytes(data)
        next(x for x in a.scroll.widget().findChildren(QPushButton)
             if x.text() == "Tekrar gönder").click()
        a.people.setCurrentRow(1)
        self.wait_for(lambda: len(b.history["Ada"]) == 2 and a.history["Ece"][1][1].status == "İletildi")
        self.assertEqual([p.read_bytes() for p in (root / "server").glob("*.pdf")], [data])
        path.write_bytes(b"changed")
        card = b.history["Ada"][1][1]
        with patch("client.pdf_cards.serve") as serve:
            send_packet(c.connection, "Ada", "get", card.token, c.aes_key,
                        request="pdf/" + "1" * 32)
            c.commands.put(("Ada", "barrier", ["", "", "", ""], c.aes_key))
            self.wait_for(lambda: a.history["Zeynep"])
            serve.assert_not_called()
        self.assertIsNone(card.saved)
        self.assertIsNone(card.inbox)
        b.commands.put("list")
        self.wait_for(lambda: b.people.count() == 2)
        b.people.setCurrentRow(0)
        def find(text):
            return next((x for x in b.scroll.widget().findChildren(QPushButton) if x.text() == text), None)
        self.wait_for(lambda: find("İndir"))
        self.assertFalse(find("Aç").isEnabled())
        dest = root / "koru.pdf"
        dest.write_bytes(b"protected")
        digest = card.digest
        card.digest = "0" * 64
        b.files.download(card, dest)
        self.wait_for(lambda: card.inbox is None)
        self.assertFalse(find("Aç").isEnabled())
        self.assertEqual(dest.read_bytes(), b"protected")
        card.digest = digest
        for name in ("ilk.pdf", "tekrar.pdf"):
            dest = root / name
            with patch.object(QFileDialog, "exec", return_value=1), \
                    patch.object(QFileDialog, "selectedFiles", return_value=[str(dest)]):
                find("İndir").click()
            self.wait_for(lambda: card.saved == dest)
            self.assertEqual(dest.read_bytes(), data)
            self.assertEqual(card.status, "İndirildi")
            with patch("client.gui.QDesktopServices.openUrl", return_value=True) as launch:
                find("Aç").click()
                self.assertEqual(Path(launch.call_args.args[0].toLocalFile()), dest)
        c.receive()
        self.assertFalse(any(c.history.values()))
        self.assertFalse((root / "Zeynep").exists())
        for old, name, peer in ((a, "Ada", "Ece"), (b, "Ece", "Ada")):
            old.close()
            self.wait_for(lambda: name not in self.server.connected_client_ids())
            new = self.connect_client(name, mode)
            self.wait_for(lambda: any("ders notu.pdf" in row[1] for row in new.history[peer]))
