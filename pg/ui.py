"""Пользовательские сценарии PassGuard для Qt 6."""

import ctypes
import sys
import time
from pathlib import Path

from PySide6.QtCore import QEvent, QMimeData, Qt, QTimer, Signal
from PySide6.QtGui import QKeySequence, QShortcut
from PySide6.QtWidgets import (
    QApplication,
    QDialog,
    QFileDialog,
    QFormLayout,
    QInputDialog,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPlainTextEdit,
    QProgressBar,
    QScrollArea,
    QStackedWidget,
    QWidget,
)

from .analysis import LEVELS, generate, online, phrase
from .crypto import AES, GOST
from .style import (
    Meter,
    addrow,
    art,
    box,
    button,
    checkbox,
    combo,
    field,
    fill,
    icon,
    label,
    row,
    spin,
    table,
)
from .vault import FIELDS, Problem, stamp

PROFILES = {GOST: "ГОСТ   ·   Кузнечик / MGM", AES: "Международный   ·   AES-256-GCM"}
NAV = [
    ("Хранилище", "vault"),
    ("Генератор", "gen"),
    ("Проверка пароля", "check"),
    ("Аудит", "report"),
    ("Копии и импорт", "folder"),
    ("Журнал", "log"),
    ("Настройки", "settings"),
]
ENTROPY = (
    "* Оценка для равномерного случайного выбора символов. Реальная стойкость может быть ниже."
)


def form(pairs):
    w = QWidget()
    f = QFormLayout(w)
    f.setContentsMargins(0, 0, 0, 0)
    f.setVerticalSpacing(9)
    f.setHorizontalSpacing(18)
    f.setFieldGrowthPolicy(QFormLayout.AllNonFixedFieldsGrow)
    for title, widget in pairs:
        f.addRow(label(title, "small"), widget)
    return w


def scroll(w):
    s = QScrollArea()
    s.setWidgetResizable(True)
    s.setWidget(w)
    w.setAutoFillBackground(False)
    return s


def confirm(owner, text):
    msg = QMessageBox(owner)
    msg.setWindowTitle("PassGuard")
    msg.setTextFormat(Qt.PlainText)
    msg.setText(text)
    yes = msg.addButton("Продолжить", QMessageBox.AcceptRole)
    no = msg.addButton("Отмена", QMessageBox.RejectRole)
    msg.setDefaultButton(no)
    msg.exec()
    return msg.clickedButton() == yes


def dialog(owner, title, width=560, height=500):
    d = QDialog(owner)
    d.setWindowTitle(title)
    d.resize(width, min(height, owner.screen().availableGeometry().height() - 40))
    content = box("card", margin=18)
    fill(content, label(title, "title"))
    from PySide6.QtWidgets import QVBoxLayout

    QVBoxLayout(d).addWidget(scroll(content))
    return d, content


class Window(QMainWindow):
    """Главное окно и автомат состояний хранилища."""

    closed = Signal()

    def __init__(self, v):
        super().__init__()
        self.v = v
        self.a = v.analyzer
        self.closing = False
        self.profile_dialog = None
        self.login_view = None
        self.setWindowTitle("PassGuard")
        self.setWindowIcon(icon("brand", side=64))
        screen = QApplication.primaryScreen().availableGeometry()
        self.resize(min(1080, screen.width() - 12), min(680, screen.height() - 40))
        self.setMinimumSize(900, 550)
        self.clock = QTimer(self)
        self.clock.timeout.connect(self.tick)
        self.clock.start(500)
        self.activity = time.monotonic()
        self.clip = QTimer(self)
        self.clip.setSingleShot(True)
        self.clip.timeout.connect(self.clear_clip)
        self.clip_id = None
        self.deadline = 0
        self.locking = False
        self.page = None
        self.hook = False
        QApplication.instance().installEventFilter(self)
        shortcut = QShortcut(QKeySequence("Ctrl+L"), self)
        shortcut.setContext(Qt.ApplicationShortcut)
        shortcut.activated.connect(self.lock)
        self.auth()
        if sys.platform == "win32":
            self.hook = bool(
                ctypes.windll.wtsapi32.WTSRegisterSessionNotification(
                    ctypes.c_void_p(int(self.winId())), 0
                )
            )
        elif sys.platform == "linux":
            from PySide6.QtDBus import QDBusConnection

            self.hook = QDBusConnection.sessionBus().connect(
                "",
                "",
                "org.freedesktop.ScreenSaver",
                "ActiveChanged",
                self,
                "1screen_lock(bool)",
            )

    from PySide6.QtCore import Slot

    @Slot(bool)
    def screen_lock(self, active):
        if active:
            self.lock("Блокировка сеанса")

    def nativeEvent(self, kind, message):
        if sys.platform == "win32" and kind == b"windows_generic_MSG":
            from ctypes.wintypes import MSG

            m = MSG.from_address(int(message))
            if m.message == 0x02B1 and m.wParam == 7:
                self.screen_lock(True)
        return super().nativeEvent(kind, message)

    def eventFilter(self, obj, e):
        if (
            e.type() == QEvent.KeyPress
            and isinstance(obj, QLineEdit)
            and obj.property("secret")
        ):
            if e.matches(QKeySequence.Copy) or e.matches(QKeySequence.Cut):
                if (
                    obj.echoMode() == QLineEdit.Normal
                    and obj.hasSelectedText()
                    and self.v.cipher
                ):
                    self.copy(obj.selectedText())
                return True
        if e.type() in (
            QEvent.KeyPress,
            QEvent.MouseButtonPress,
            QEvent.MouseMove,
            QEvent.Wheel,
            QEvent.TouchBegin,
        ):
            self.activity = time.monotonic()
        return False

    def changeEvent(self, e):
        if (
            e.type() == QEvent.WindowStateChange
            and self.isMinimized()
            and self.v.cfg["minimize"]
        ):
            self.lock("Сворачивание окна")
        super().changeEvent(e)

    def closeEvent(self, e):
        """Останавливаем таймеры до закрытия базы и удаления виджетов."""
        if self.closing:
            e.accept()
            return
        self.closing = True
        if self.profile_dialog:
            self.profile_dialog.reject()
        self.clock.stop()
        self.clip.stop()
        QApplication.instance().removeEventFilter(self)
        try:
            self.clear_clip()
            if self.hook and sys.platform == "win32":
                ctypes.windll.wtsapi32.WTSUnRegisterSessionNotification(
                    ctypes.c_void_p(int(self.winId()))
                )
        finally:
            try:
                self.v.lock("Выход")
            finally:
                e.accept()
                self.closed.emit()

    def tick(self):
        """Проверяет таймер бездействия и состояние временной блокировки."""
        if self.closing:
            return
        rem = self.v.journal.remaining()
        if self.v.cipher:
            if rem or time.monotonic() - self.activity >= 60 * self.v.cfg["idle"]:
                self.lock("Автоматическая блокировка")
            elif self.deadline and time.monotonic() > self.deadline:
                self.status.setText(self.status_text())
                self.deadline = 0
        elif self.login_view is not None and self.centralWidget() is self.login_view:
            self.entry.setEnabled(not rem)
            self.submit.setEnabled(not rem)
            self.restore_button.setEnabled(not rem)
            self.countdown.setText(
                f"Вход заблокирован ещё на {rem // 60:02}:{rem % 60:02}" if rem else ""
            )
            self.countdown.setVisible(bool(rem))

    def copy(self, text):
        """Помечает данные в буфере обмена и запускает таймер очистки."""
        if not text or not self.v.cipher:
            return
        import secrets

        self.clip_id = secrets.token_bytes(16)
        m = QMimeData()
        m.setText(text)
        m.setData("application/x-passguard", self.clip_id)
        for key in ("CanIncludeInClipboardHistory", "CanUploadToCloudClipboard"):
            m.setData(f'application/x-qt-windows-mime;value="{key}"', b"\0" * 4)
        QApplication.clipboard().setMimeData(m)
        sec = self.v.cfg["clipboard"]
        self.clip.start(sec * 1000)
        self.flash(f"Скопировано. Очистка через {sec} с.")

    def clear_clip(self):
        """Очищает буфер только при сохранении метки PassGuard."""
        if self.clip_id:
            m = QApplication.clipboard().mimeData()
            if m and bytes(m.data("application/x-passguard")) == self.clip_id:
                QApplication.clipboard().clear()
            self.clip_id = None
            self.clip.stop()

    def lock(self, reason="Ручная блокировка"):
        """Завершает сеанс, освобождает дескрипторы и очищает изменяемые буферы."""
        if self.closing or self.locking or not self.v.cipher:
            return
        self.locking = True
        try:
            self.clear_clip()
            for widget in QApplication.topLevelWidgets():
                if isinstance(widget, QDialog) and widget.isVisible():
                    widget.reject()
            for edit in self.findChildren(QLineEdit):
                edit.clear()
            for edit in self.findChildren(QPlainTextEdit):
                edit.clear()
            try:
                self.v.lock(reason)
            finally:
                self.page = None
                self.deadline = 0
                self.auth()
        finally:
            self.locking = False

    def banner(self):
        warnings = []
        if self.a.bad:
            warnings.append(
                "Ограниченный режим. Не прошли проверку файлы "
                + ", ".join(sorted(self.a.bad))
                + "."
            )
        if not self.v.journal.valid:
            warnings.append("Целостность журнала нарушена.")
        return label(" ".join(warnings), "warn", True) if warnings else None

    def auth(self):
        """Отображает создание хранилища либо форму входа."""
        new = not self.v.path.exists()
        root = box("root", True, space=0)
        side = box("rail", margin=36, space=20)
        side.setFixedWidth(360)
        fill(
            side,
            row(art("brand", 39), label("PassGuard", "brand"), 1),
            1,
            art("vault", 80),
            label("Личное\nхранилище", "hero"),
            label(
                "Пароли и заметки хранятся на этом компьютере в зашифрованном виде.",
                "pale",
                True,
            ),
            1,
            label("●   Локальный режим", "pale"),
        )
        center = box(margin=24)
        card = box("card", margin=24, space=10)
        card.setMaximumWidth(540)
        card.setMinimumWidth(420)
        self.entry = field("Введите мастер-пароль", True)
        repeat = field("Повторите мастер-пароль", True)
        profile = combo(list(PROFILES.values()))
        fill(
            card,
            label("Создание хранилища" if new else "Вход в хранилище", "title"),
            self.banner(),
        )
        if new:
            meter = Meter(self.a, False)
            self.entry.textChanged.connect(meter.show_score)
            fill(
                card,
                label("Профиль шифрования", "small"),
                profile,
                label("Мастер-пароль", "small"),
                self.entry,
                repeat,
                label(
                    "От 12 символов, оба регистра, цифра и знак. Оценка от «Стойкий».",
                    "muted",
                    True,
                ),
                meter,
                label(
                    "Если вы забудете мастер-пароль, восстановить доступ будет невозможно.",
                    "warn",
                    True,
                ),
            )
        else:
            fill(
                card,
                label("Для разблокировки введите мастер-пароль.", "muted"),
                self.entry,
            )

        def submit():
            if not self.entry.text():
                raise Problem("Введите мастер-пароль.")
            if new:
                if self.entry.text() != repeat.text():
                    raise Problem("Пароли не совпадают.")
                self.v.create(self.entry.text(), list(PROFILES)[profile.currentIndex()])
            else:
                try:
                    self.v.unlock(self.entry.text())
                finally:
                    self.entry.clear()
            self.entry.clear()
            repeat.clear()
            self.dashboard()

        self.submit = button(
            "Создать хранилище" if new else "Разблокировать", submit, "primary", "lock"
        )
        self.restore_button = button("Восстановить из копии", self.restore)
        self.countdown = label("", "warn")
        fill(card, self.countdown, self.submit, self.restore_button)
        if new:
            self.entry.returnPressed.connect(repeat.setFocus)
        (repeat if new else self.entry).returnPressed.connect(self.submit.click)
        fill(center, 1, row(1, card, 1), 1)
        fill(root, side, scroll(center))
        self.setCentralWidget(root)
        self.login_view = root
        self.entry.setFocus()
        self.tick()

    def restore(self):
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Выберите резервную копию",
            str(self.v.backups),
            "PassGuard (*.pgvault)",
            options=QFileDialog.DontUseNativeDialog,
        )
        if not path:
            return
        if self.v.path.exists() and not confirm(
            self,
            "Заменить текущее хранилище данными копии? Предыдущее состояние будет сохранено отдельно.",
        ):
            return
        pw, ok = QInputDialog.getText(
            self, "Восстановление", "Мастер-пароль резервной копии", QLineEdit.Password
        )
        if ok:
            self.v.restore(Path(path), pw)
            self.auth()
            QMessageBox.information(
                self,
                "PassGuard",
                "Копия восстановлена. Введите её мастер-пароль для входа.",
            )

    def status_text(self):
        return "Кузнечик / MGM" if self.v.cipher.profile == GOST else "AES-256-GCM"

    def flash(self, text):
        self.status.setText(text)
        self.deadline = time.monotonic() + 4

    def dashboard(self):
        """Создаёт боковую навигацию разблокированного сеанса."""
        self.activity = time.monotonic()
        root = box("root", True, space=0)
        side = box("rail", margin=14, space=6)
        side.setFixedWidth(225)
        self.nav = []
        fill(side, row(art("brand", 36), label("PassGuard", "brand"), 1))
        side.layout().addSpacing(26)
        for index, (name, symbol) in enumerate(NAV):
            b = button("  " + name, lambda i=index: self.go(i), "nav", symbol)
            self.nav.append(b)
            fill(side, b)
        self.status = label(self.status_text(), "pale", True)
        fill(side, 1, self.status, button("  Заблокировать", self.lock, "nav", "lock"))
        self.content = box(margin=24)
        fill(root, side, self.content)
        self.login_view = None
        self.entry = self.submit = self.restore_button = self.countdown = None
        self.setCentralWidget(root)
        self.go(0)

    def go(self, index):
        """Переключает раздел, удаляя предыдущее представление."""
        if not self.v.cipher:
            return
        for i, b in enumerate(self.nav):
            b.setObjectName("active" if i == index else "nav")
            b.style().unpolish(b)
            b.style().polish(b)
        lay = self.content.layout()
        while lay.count():
            w = lay.takeAt(0).widget()
            w.hide()
            w.deleteLater()
        self.page = box(space=14)
        screen = [
            self.records,
            self.generator,
            self.checker,
            self.audit,
            self.files,
            self.events,
            self.settings,
        ][index]
        header = row(label(NAV[index][0], "title"), 1)
        if index == 0:
            fill(header, button("Новая запись", self.edit, "primary", "plus"))
        else:
            fill(header, label("●  Локально", "green"))
        fill(self.content, header, self.banner())
        screen()
        fill(self.content, self.page if index in (0, 3, 5) else scroll(self.page))

    def records(self):
        """Строит таблицу с поиском и фильтрами."""
        search = field("Поиск по названию, логину, адресу или тегу")
        groups = combo(
            ["Все группы"] + sorted({r["group"] for r in self.v.items.values() if r["group"]})
        )
        levels = combo(["Любая стойкость"] + LEVELS)
        groups.setMaximumWidth(170)
        t = table(["Название", "Логин", "Группа", "Стойкость"])
        self.grid = t
        count = label("", "muted")

        def select(fn):
            if t.currentRow() >= 0:
                fn(t.item(t.currentRow(), 0).data(Qt.UserRole))

        actions = row(
            button("Открыть", lambda: select(self.edit)),
            button(
                "Логин",
                lambda: select(lambda i: self.copy(self.v.items[i]["login"])),
                "",
                "copy",
            ),
            button(
                "Пароль",
                lambda: select(lambda i: self.copy(self.v.password(i))),
                "",
                "copy",
            ),
            1,
            button("Удалить", lambda: select(self.remove), "danger"),
        )
        empty = fill(
            box("card", margin=22),
            1,
            row(1, art("key", 60), 1),
            row(1, label("Пока нет записей", "sub"), 1),
            row(
                1,
                label("Добавьте первую запись или перенесите данные из CSV.", "muted"),
                1,
            ),
            row(
                1,
                button("Добавить запись", self.edit, "primary", "plus"),
                button("Импорт CSV", self.import_csv),
                1,
            ),
            1,
        )

        def refresh():
            keys = self.v.search(
                search.text(),
                groups.currentText() if groups.currentIndex() else None,
                levels.currentIndex() - 1 if levels.currentIndex() else None,
            )
            t.setRowCount(0)
            for i in sorted(keys, key=lambda i: self.v.items[i]["title"].casefold()):
                r = self.v.items[i]
                addrow(
                    t,
                    [
                        r["title"],
                        r["login"] or "—",
                        r["group"] or "—",
                        LEVELS[r["level"]],
                    ],
                    i,
                    r["level"],
                )
            actions.setEnabled(bool(keys))
            if keys:
                t.selectRow(0)
            count.setText(f"Показано {len(keys)} из {len(self.v.items)}")

        for signal in [
            search.textChanged,
            groups.currentIndexChanged,
            levels.currentIndexChanged,
        ]:
            signal.connect(refresh)
        t.cellDoubleClicked.connect(lambda *_: select(self.edit))
        if self.v.items:
            fill(
                self.page,
                row(search, groups, levels),
                t,
                row(count, 1, label("Двойной щелчок открывает запись", "muted")),
                actions,
            )
            refresh()
        else:
            fill(self.page, empty)

    def remove(self, i):
        if (
            confirm(self, "Удалить выбранную запись вместе с историей паролей?")
            and self.v.cipher
        ):
            self.v.delete(i)
            self.go(0)

    def edit(self, i=None, initial=""):
        """Открывает модальное окно записи с оценкой при вводе."""
        d, body = dialog(self, "Изменить запись" if i else "Новая запись", 660, 675)
        r = self.v.items.get(i, {})
        fields = {k: field("", k == "password", n) for k, n in FIELDS.items() if k != "note"}
        note = QPlainTextEdit()
        note.setFixedHeight(68)
        for k, f in fields.items():
            f.setText(r.get(k, ""))
        note.setPlainText(r.get("note", ""))
        pwd = fields["password"]
        pwd.setText(self.v.password(i) if i else initial)
        meter = Meter(self.a, False)

        def update():
            meter.show_score(pwd.text(), fields["title"].text(), fields["login"].text())

        for k in ("title", "login", "password"):
            fields[k].textChanged.connect(update)
        update()
        group = combo(sorted(set(self.v.groups.values())))
        group.setEditable(True)
        group.setEditText(r.get("group", ""))
        group.lineEdit().setMaxLength(100)
        fields["url"].setPlaceholderText("https://")

        def fresh():
            pwd.setEchoMode(QLineEdit.Password)
            pwd.setText(generate()[0])

        def save():
            record = {k: f.text() for k, f in fields.items()}
            record.update(note=note.toPlainText(), group=group.currentText())
            self.v.save(record, i)
            d.accept()
            self.go(0)
            self.flash("Запись сохранена")

        fill(
            body,
            form(
                [
                    ("Название", fields["title"]),
                    ("Адрес", fields["url"]),
                    ("Логин", fields["login"]),
                    (
                        "Пароль",
                        row(
                            pwd,
                            button("", fresh, "", "refresh"),
                            button("", lambda: self.copy(pwd.text()), "", "copy"),
                        ),
                    ),
                ]
            ),
            meter,
            form([("Группа", group), ("Теги", fields["tags"]), ("Заметка", note)]),
        )
        if i:
            fill(
                body,
                row(
                    label(
                        f"Создано {stamp(r['created'])}   •   Пароль от {stamp(r['changed'])}",
                        "muted",
                        True,
                    ),
                    1,
                    button("История", lambda: self.past(i, d)),
                ),
            )
        fill(
            body,
            1,
            row(
                label("* Верхняя оценка энтропии", "muted"),
                1,
                button("Отмена", d.reject),
                button("Сохранить", save, "primary"),
            ),
        )
        d.exec()
        d.deleteLater()

    def past(self, i, parent):
        d, body = dialog(parent, "История паролей", 520, 430)
        records = self.v.history(i)
        if not records:
            fill(body, label("Предыдущих паролей нет."))
        for when, p in records:
            f = field("", True)
            f.setReadOnly(True)
            f.setText(p)
            fill(
                body,
                row(
                    label(stamp(when), "small"),
                    f,
                    button("", lambda w=f: self.copy(w.text()), "", "copy"),
                ),
            )
        fill(body, 1, button("Закрыть", d.accept))
        d.exec()
        d.deleteLater()

    def generator(self):
        """Настраивает генерацию паролей и фраз."""
        mode = combo(["Случайный пароль", "Парольная фраза"])
        n = spin(8, 128, 20)
        count = spin(4, 12, 6)
        options = [
            checkbox(s, i in (0, 1, 4, 5))
            for i, s in enumerate(("a–z", "A–Z", "а–я", "А–Я", "0–9", "! @ #"))
        ]
        exclude = checkbox("Исключить похожие символы (0, O, 1, l, I)", True)
        lang = combo(["Русский", "Английский"])
        sep = field("Разделитель", n=4)
        sep.setText("-")
        choices = QStackedWidget()
        choices.addWidget(fill(box(), row(label("Длина"), n, 1, *options), exclude))
        choices.addWidget(
            fill(
                box(),
                row(label("Слов"), count, label("Язык"), lang, label("Разделитель"), sep),
                1,
            )
        )
        mode.currentIndexChanged.connect(choices.setCurrentIndex)
        output = field("", True)
        output.setReadOnly(True)
        bits = label("", "green")
        meter = Meter(self.a)

        def refresh():
            if mode.currentIndex():
                words = self.a.words.get(["ru", "en"][lang.currentIndex()], [])
                text, h = phrase(words, count.value(), sep.text())
            else:
                text, h = generate(
                    n.value(),
                    [i for i, b in enumerate(options) if b.isChecked()],
                    exclude.isChecked(),
                )
            output.setEchoMode(QLineEdit.Password)
            output.setText(text)
            bits.setText(f"Энтропия генератора ≈ {h:.1f} бит")
            meter.show_score(text)
            meter.value.setText(f"{len(text)} симв.")

        fill(
            self.page,
            fill(
                box("card", margin=19),
                row(mode, 1, button("Сгенерировать", refresh, "primary", "refresh")),
                choices,
                row(
                    output,
                    button("Копировать", lambda: self.copy(output.text()), "", "copy"),
                ),
                row(
                    bits,
                    1,
                    button("В новую запись", lambda: self.edit(initial=output.text())),
                ),
            ),
            meter,
            label(
                "Для пароля оценка учитывает выбранный алфавит и длину. Для фразы — размер словаря и число слов.",
                "muted",
                True,
            ),
            1,
        )
        mode.currentIndexChanged.connect(refresh)
        refresh()

    def checker(self):
        """Проверяет введённый пароль без добавления в базу."""
        f = field("Введите пароль для локальной проверки", True)
        meter = Meter(self.a)
        result = label("", "green", True)
        net = button("Проверить в HIBP", lambda: remote())
        net.setEnabled(False)

        def update(p):
            result.clear()
            net.setEnabled(bool(p) and self.v.cfg["online"])
            meter.show_score(p)

        def remote():
            if not self.v.cfg["online"] or not f.text():
                return
            hits = online(f.text())
            meter.show_score(f.text(), remote=bool(hits))
            result.setText(f"По данным HIBP совпадений — {hits}.")

        f.textChanged.connect(update)
        fill(
            self.page,
            fill(
                box("card", margin=20),
                label("Проверка без сохранения", "sub"),
                f,
                row(
                    label(
                        "В HIBP передаются 5 символов хеша."
                        if self.v.cfg["online"]
                        else "Онлайн-проверка отключена в настройках.",
                        "muted",
                        True,
                    ),
                    1,
                    net,
                ),
                result,
            ),
            meter,
            label(ENTROPY, "muted", True),
            label(
                "Итог соответствует меньшей из двух оценок. Пароль из стоп-листа, совпадение с фильтром или длина менее 8 символов ограничивают оценку уровнем «Слабый». Фильтр допускает ложные совпадения.",
                "muted",
                True,
            ),
            1,
        )

    def audit(self):
        """Находит слабые, повторяющиеся, устаревшие и потенциально утёкшие пароли."""
        report = self.v.audit()
        t = table(["Название", "Код записи", "Замечания"])
        for i, flags in report.items():
            addrow(t, [self.v.items[i]["title"], i[:12], ", ".join(flags)], i)
        t.cellDoubleClicked.connect(lambda r, c: self.edit(t.item(r, 0).data(Qt.UserRole)))

        def export():
            path = self.target("html")
            if path and self.v.cipher:
                self.v.html(path, report)
                self.flash("Отчёт сохранён")

        fill(
            self.page,
            row(
                label(
                    f"Проверено {len(self.v.items)}   •   Требуют внимания {len(report)}",
                    "sub",
                ),
                1,
                button("Сохранить HTML", export),
            ),
            t,
            label(
                f"Порог давности — {self.v.cfg['age']} дн. В отчёт попадут только коды записей и замечания.",
                "muted",
                True,
            ),
        )
        if not report:
            fill(
                self.page,
                label(
                    "Проблем не найдено." if self.v.items else "Добавьте записи для проверки.",
                    "green",
                ),
            )

    def target(self, ext):
        path, _ = QFileDialog.getSaveFileName(
            self,
            "Сохранить в новый файл",
            f"PassGuard-{time.strftime('%Y%m%d-%H%M%S')}.{ext}",
            f"PassGuard (*.{ext})",
            options=QFileDialog.DontUseNativeDialog,
        )
        if not path:
            return None
        return Path(path).with_suffix("." + ext)

    def import_csv(self):
        """Добавляет все строки валидного CSV одной транзакцией."""
        path, _ = QFileDialog.getOpenFileName(
            self,
            "Импорт CSV",
            "",
            "CSV (*.csv)",
            options=QFileDialog.DontUseNativeDialog,
        )
        if (
            path
            and self.v.cipher
            and confirm(
                self,
                "Записи будут добавлены. После проверки удалите исходный CSV с открытыми паролями.",
            )
        ):
            count = self.v.import_csv(Path(path))
            self.go(0)
            self.flash(f"Импортировано записей — {count}")

    def files(self):
        """Открывает операции с копиями и CSV."""

        def backup():
            path = self.target("pgvault")
            if path and self.v.cipher:
                self.v.backup(path)
                self.flash("Копия сохранена")

        def export():
            if not confirm(
                self,
                "Все пароли будут записаны открытым текстом. Не открывайте CSV в табличном редакторе из-за возможных формул.",
            ):
                return
            path = self.target("csv")
            if not path or not self.v.cipher:
                return
            p, ok = QInputDialog.getText(
                self,
                "Подтверждение экспорта",
                "Введите мастер-пароль",
                QLineEdit.Password,
            )
            if ok and self.v.cipher:
                self.v.export_csv(path, p, True)
                self.flash("CSV сохранён")

        fill(
            self.page,
            fill(
                box("card", margin=22),
                label("Зашифрованная копия", "sub"),
                label(
                    "После каждого изменения сохраняется копия. Доступны пять последних версий. Чтобы восстановить данные, заблокируйте хранилище и выберите «Восстановить из копии».",
                    "muted",
                    True,
                ),
                row(button("Сохранить .pgvault", backup, "primary", "folder"), 1),
            ),
            fill(
                box("card", margin=22),
                label("Перенос записей", "sub"),
                label(
                    "Поддерживаются CSV в UTF-8 с названиями столбцов Chrome, Bitwarden и PassGuard. Импорт добавляет записи без удаления имеющихся.",
                    "muted",
                    True,
                ),
                label(
                    "CSV содержит открытые пароли. Удалите файл после переноса.",
                    "warn",
                    True,
                ),
                row(
                    button("Импорт CSV", self.import_csv),
                    button("Экспорт CSV", export, "danger"),
                    1,
                ),
            ),
            1,
        )

    def events(self):
        """Отображает события от новых к старым."""
        t = table(["Дата и время", "Событие", "Код записи", "Результат"])
        for when, name, ident, ok in reversed(self.v.journal.rows):
            addrow(t, [stamp(when), name, ident[:12] or "—", "Успех" if ok else "Ошибка"])
        fill(
            self.page,
            label(
                "Цепочка HMAC проверена при запуске."
                if self.v.journal.valid
                else "Журнал повреждён.",
                "muted",
            ),
            t,
        )

    def settings(self):
        """Отображает параметры безопасности, профиль и смену мастер-пароля."""
        c = self.v.cfg.copy()
        idle = spin(1, 60, c["idle"])
        clip = spin(10, 120, c["clipboard"])
        age = spin(1, 3650, c["age"])
        mini = checkbox("Блокировать при сворачивании", c["minimize"])
        net = checkbox("Разрешить ручную проверку в Have I Been Pwned", c["online"])
        current = label(PROFILES[self.v.cipher.profile], "green")

        def save():
            self.v.configure(
                dict(
                    idle=idle.value(),
                    clipboard=clip.value(),
                    age=age.value(),
                    minimize=mini.isChecked(),
                    online=net.isChecked(),
                )
            )
            self.flash("Настройки сохранены")

        fill(
            self.page,
            fill(
                box("card", True, margin=18),
                fill(box(space=4), label("Профиль шифрования", "sub"), current),
                1,
                button("Сменить профиль шифрования", lambda: self.change_profile(current)),
            ),
            fill(
                box("card", margin=22),
                label("Безопасность", "sub"),
                form(
                    [
                        ("Блокировка при бездействии, мин", idle),
                        ("Очистка буфера обмена, с", clip),
                        ("Срок смены пароля, дней", age),
                    ]
                ),
                mini,
                net,
                label(
                    "Запрос отправляется только по кнопке в разделе проверки. Сервис получает первые 5 знаков SHA-1 и сетевой адрес.",
                    "muted",
                    True,
                ),
                row(
                    button("Сохранить", save, "primary"),
                    1,
                    button("Сменить мастер-пароль", self.change),
                ),
            ),
            fill(
                box("card", margin=19),
                label("О программе", "sub"),
                label(
                    "PassGuard 1.1   •   Учебная версия   •   Не является сертифицированным СКЗИ",
                    "muted",
                    True,
                ),
                label(
                    "Контроль блокировки сеанса ОС подключён."
                    if self.hook
                    else "Сигнал блокировки ОС недоступен. Используйте Ctrl+L.",
                    "muted",
                    True,
                ),
            ),
            1,
        )

    def change_profile(self, current):
        """Перешифровывает базу небольшими порциями с возможностью отмены."""
        target = AES if self.v.cipher.profile == GOST else GOST
        d, body = dialog(self, "Смена профиля шифрования", 570, 395)
        self.profile_dialog = d
        password = field("Текущий мастер-пароль", True)
        progress = QProgressBar()
        progress.hide()
        state = label("Для подтверждения введите мастер-пароль.", "small", True)
        timer = QTimer(d)
        steps = None

        def finish():
            timer.stop()
            password.clear()
            if steps is not None:
                steps.close()

        def advance():
            nonlocal steps
            try:
                done, total = next(steps)
            except StopIteration as result:
                current.setText(PROFILES[target])
                self.deadline = 0
                self.status.setText(self.status_text())
                d.accept()
                if result.value:
                    QMessageBox.warning(self, "PassGuard", result.value)
                return
            except Problem as error:
                timer.stop()
                steps = None
                if self.v.journal.remaining():
                    self.lock("Автоматическая блокировка")
                    return
                progress.hide()
                password.show()
                password.setFocus()
                state.setText(str(error))
                state.setObjectName("warn")
                state.style().polish(state)
                return
            except Exception:
                d.reject()
                raise
            if total:
                state.setText(f"Перешифрование данных: {done} из {total}")
                progress.setRange(0, total)
                progress.setValue(done)
            else:
                state.setText("Создание резервной копии и подготовка ключа…")

        def start():
            nonlocal steps
            if steps is not None or not password.text():
                return
            steps = self.v.profile_change_steps(password.text(), target)
            password.clear()
            password.hide()
            submit.setEnabled(False)
            state.setObjectName("small")
            state.style().polish(state)
            state.setText("Проверка мастер-пароля…")
            progress.setRange(0, 0)
            progress.show()
            timer.start(10)

        timer.timeout.connect(advance)
        d.finished.connect(finish)
        submit = button("Сменить профиль", start, "primary")
        submit.setEnabled(False)
        password.textChanged.connect(lambda text: submit.setEnabled(bool(text)))
        password.returnPressed.connect(start)
        fill(
            body,
            form(
                [
                    ("Сейчас", label(current.text())),
                    ("Новый профиль", label(PROFILES[target], "green")),
                ]
            ),
            label(
                "Сначала PassGuard сохранит зашифрованную копию в папке backups. "
                "Затем программа перешифрует записи, группы и историю. "
                "Мастер-пароль останется прежним.",
                "muted",
                True,
            ),
            state,
            password,
            progress,
            1,
            row(button("Отмена", d.reject), 1, submit),
        )
        password.setFocus()
        try:
            d.exec()
        finally:
            finish()
            self.profile_dialog = None
            d.deleteLater()

    def change(self):
        """Запрашивает старый пароль и подтверждение нового."""
        d, body = dialog(self, "Смена мастер-пароля", 560, 550)
        old, new, repeat = [
            field(s, True)
            for s in (
                "Текущий мастер-пароль",
                "Новый мастер-пароль",
                "Подтвердите новый пароль",
            )
        ]
        meter = Meter(self.a, False)
        new.textChanged.connect(meter.show_score)

        def save():
            if new.text() != repeat.text():
                raise Problem("Новые пароли не совпадают.")
            if new.text() == old.text():
                raise Problem("Выберите другой пароль.")
            self.v.change(old.text(), new.text())
            d.accept()
            self.flash("Мастер-пароль изменён")

        fill(
            body,
            old,
            new,
            repeat,
            meter,
            label(
                "Старые резервные копии по-прежнему открываются прежним мастер-паролем.",
                "warn",
                True,
            ),
            1,
            button("Сменить пароль", save, "primary"),
        )
        d.exec()
        d.deleteLater()
