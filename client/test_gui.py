import os
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication, QFileDialog, QMessageBox
from server.config import ServerConfig
from server.relay_server import InsecureRelayServer
from server.protocol import MessageType as M
from .gui import Client


class GuiTest(unittest.TestCase):
    def wait_for(self, check):
        limit = time.monotonic() + 6
        while not check():
            self.app.processEvents()
            time.sleep(.01)
            self.assertLess(time.monotonic(), limit, [w.warning.text() for w in self.windows])

    def test_private_delivery(self):
        self.app = QApplication.instance() or QApplication([])
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root = Path(tmp.name)
        server = InsecureRelayServer(ServerConfig(
            host="127.0.0.1", port=0, received_dir=root / "server"))
        server.start()
        self.addCleanup(server.stop)
        self.windows = []
        for name in ("Ada", "Ece", "Zeynep"):
            window = Client()
            self.windows.append(window)
            self.addCleanup(window.close)
            window.user.setText(name)
            window.port.setText(str(server.port))
            window.join.click()
            window.files.folder = root / name
            self.wait_for(lambda: window.currentIndex() == 1)
        a, b, c = self.windows
        a.commands.put("list")
        self.wait_for(lambda: a.people.count() == 2)
        self.assertFalse(a.submit.isEnabled() or a.pdf.isEnabled())
        with patch.object(QMessageBox, "information") as notice:
            a.groups.create.click()
            notice.assert_called_once_with(a.groups, "Gruplar", "Grup özelliği yakında eklenecek")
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
        path.write_bytes(data)
        with patch.object(QFileDialog, "getOpenFileName", return_value=(str(path), "")):
            a.pdf.click()
        a.people.setCurrentRow(1)
        self.wait_for(lambda: len(b.history["Ada"]) == 2 and "[ACK]" in a.history["Ece"][1][1])
        for folder in ("server", "Ece"):
            self.assertEqual([p.read_bytes() for p in (root / folder).glob("*.pdf")], [data])
        c.receive()
        self.assertFalse(any(c.history.values()))
        self.assertFalse((root / "Zeynep").exists())
