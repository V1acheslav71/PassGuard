"""Проверка окон без доступа к пользовательскому профилю."""

import os
import tempfile
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QLineEdit, QPushButton

from main import integrity
from pg.analysis import Analyzer, generate
from pg.style import STYLE
from pg.ui import Window
from pg.vault import AES, FIELDS, Vault

if os.name == "nt" and os.environ.get("QT_QPA_PLATFORM") == "offscreen":
    os.environ.setdefault("QT_QPA_FONTDIR", "C:/Windows/Fonts")
app = QApplication([])
app.setStyle("Fusion")
app.setStyleSheet(STYLE)


def shot(name, w):
    app.processEvents()
    w.grab().save("preview" + str(name) + ".png")


with tempfile.TemporaryDirectory(dir=".") as home:
    win = Window(Vault(Path(home), Analyzer(integrity())))
    win.resize(1080, 680)
    win.show()
    shot("start", win)
    p = generate()[0]
    while win.a.score(p).level < 3:
        p = generate()[0]
    win.v.create(p, AES)
    win.dashboard()
    shot("empty", win)
    for title, group in [
        ("Университет", "Учёба"),
        ("Основная почта", "Личное"),
        ("Облачный диск", "Учёба"),
    ]:
        win.v.save(
            dict.fromkeys(FIELDS, "")
            | dict(
                title=title,
                login="example@local",
                password=generate()[0] if group == "Личное" else "Password123!",
                group=group,
            )
        )
    for j in range(7):
        win.go(j)
        if j == 2:
            win.page.findChild(QLineEdit).setText("Password123!")
        shot(j, win)

    def profile_preview():
        d = app.activeModalWidget()
        shot("profile", d)
        d.reject()

    QTimer.singleShot(100, profile_preview)
    next(
        b
        for b in win.page.findChildren(QPushButton)
        if b.text() == "Сменить профиль шифрования"
    ).click()
    win.go(0)

    def snap():
        d = app.activeModalWidget()
        shot("edit", d)
        d.reject()

    QTimer.singleShot(100, snap)
    win.edit(next(iter(win.v.items)))
    win.lock()
    shot("locked", win)
    win.close()
