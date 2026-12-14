"""Оформление Qt и векторные пиктограммы."""

from PySide6.QtCore import Qt
from PySide6.QtGui import QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QCheckBox,
    QComboBox,
    QFrame,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QVBoxLayout,
)

from .analysis import LEVELS

COLORS = ["#bd374b", "#c25026", "#986500", "#107861", "#006456"]
PATHS = {
    "brand": "M12 2 3.5 5.4v6q0 7 8.5 11 8.5-4 8.5-11v-6Z M8.1 11.6l2.5 2.5 5.6-5.8",
    "vault": "M5 3h14q2 0 2 2v14q0 2-2 2H5q-2 0-2-2V5q0-2 2-2Z M3 8h2M3 16h2 M15.8 12a3.8 3.8 0 1 1-7.6 0 3.8 3.8 0 1 1 7.6 0 M12 8.2V6.6M15.8 12h1.6M12 15.8v1.6",
    "gen": "m3 21 14-14 3 3L6 24ZM12 12l3 3M5 2v6M2 5h6M18 15v6M15 18h6M16 1v3M14.5 2.5h3",
    "check": "M17 10a7 7 0 1 1-14 0 7 7 0 1 1 14 0 M15 15l6 6M7 10l2 2 4-4",
    "report": "M4 20V4h16v16ZM8 16v-3M12 16V8M16 16v-6",
    "folder": "M2 6q0-2 2-2h6l2 3h8q2 0 2 2v9q0 2-2 2H4q-2 0-2-2Z M3 10h18",
    "settings": "M3 6h4m4 0h10M3 12h10m4 0h4M3 18h4m4 0h10 M7 4h4v4H7ZM13 10h4v4h-4ZM7 16h4v4H7Z",
    "log": "M3 4h18v16H3ZM7 8h10M7 12h10M7 16h5",
    "lock": "M6 10h12q2 0 2 2v7q0 2-2 2H6q-2 0-2-2v-7q0-2 2-2ZM7 10V7a5 5 0 0 1 10 0v3M12 14v3",
    "copy": "M9 9h11v12H9ZM5 15H3V3h12v2",
    "plus": "M5 12h14M12 5v14",
    "eye": "M1.5 12Q12-3 22.5 12 12 27 1.5 12 M15 12a3 3 0 1 1-6 0 3 3 0 1 1 6 0",
    "hide": "M3 3l18 18M2 12q2-4 5-5M9 5q8-2 13 7l-3 4M16 18Q8 21 2 12",
    "refresh": "M21 5v6h-6M3 19v-6h6M4 8A9 9 0 0 1 21 11M20 16A9 9 0 0 1 3 13",
    "key": "M13 11a6 6 0 1 1-6-6 6 6 0 0 1 6 6ZM13 11h10M18 11v4M21 11v3",
}


def icon(name, color="#117c70", side=24):
    pm = QPixmap(side, side)
    pm.fill(Qt.transparent)
    svg = f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24"><path d="{PATHS[name]}" fill="none" stroke="{color}" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"/></svg>'
    painter = QPainter(pm)
    QSvgRenderer(svg.encode()).render(painter)
    painter.end()
    return QIcon(pm)


def art(name, size):
    lab = QLabel()
    lab.setPixmap(icon(name, "#18a88e", size).pixmap(size, size))
    return lab


def box(name="", horizontal=False, margin=0, space=12):
    root = QFrame()
    root.setObjectName(name)
    layout = (QHBoxLayout if horizontal else QVBoxLayout)(root)
    layout.setContentsMargins(margin, margin, margin, margin)
    layout.setSpacing(space)
    return root


def fill(parent, *items):
    lay = parent.layout()
    for w in items:
        if isinstance(w, int):
            lay.addStretch(w)
        elif w is not None:
            lay.addWidget(w)
    return parent


def row(*items):
    return fill(box(horizontal=True, space=9), *items)


def label(text, kind="", wrap=False):
    lab = QLabel()
    lab.setTextFormat(Qt.PlainText)
    lab.setObjectName(kind)
    lab.setWordWrap(wrap)
    lab.setText(text)
    return lab


def button(text, callback, kind="", symbol=None):
    b = QPushButton(text)
    b.setObjectName(kind)
    b.setCursor(Qt.PointingHandCursor)
    b.setAutoDefault(False)
    if symbol:
        b.setIcon(
            icon(
                symbol,
                "#fff"
                if kind == "primary"
                else "#c0dbdd"
                if kind in ("nav", "active")
                else "#117c70",
            )
        )
    b.clicked.connect(lambda: callback())
    return b


def combo(items):
    c = QComboBox()
    c.addItems(items)
    return c


def spin(lo, hi, value):
    s = QSpinBox()
    s.setRange(lo, hi)
    s.setValue(value)
    return s


def field(hint="", secret=False, n=256):
    f = QLineEdit()
    f.setPlaceholderText(hint)
    f.setMaxLength(n)
    f.setClearButtonEnabled(not secret)
    if secret:
        f.setProperty("secret", True)
        f.setContextMenuPolicy(Qt.NoContextMenu)
        f.setEchoMode(QLineEdit.Password)
        action = f.addAction(icon("eye"), QLineEdit.TrailingPosition)
        action.setToolTip("Показать или скрыть пароль")

        def toggle():
            masked = f.echoMode() == QLineEdit.Password
            f.setEchoMode(QLineEdit.Normal if masked else QLineEdit.Password)
            action.setIcon(icon("hide" if masked else "eye"))

        action.triggered.connect(toggle)
    return f


def checkbox(name, checked):
    b = QCheckBox(name)
    b.setChecked(checked)
    return b


def table(names):
    t = QTableWidget(0, len(names))
    t.setHorizontalHeaderLabels(names)
    t.verticalHeader().hide()
    t.verticalHeader().setDefaultSectionSize(45)
    t.horizontalHeader().setSectionResizeMode(QHeaderView.Stretch)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.SingleSelection)
    t.setShowGrid(False)
    t.setFocusPolicy(Qt.NoFocus)
    t.setAlternatingRowColors(True)
    return t


def addrow(t, cells, ident=None, level=None):
    j = t.rowCount()
    t.insertRow(j)
    for k, value in enumerate(cells):
        cell = QTableWidgetItem(str(value))
        cell.setData(Qt.UserRole, ident)
        if level is not None and k == len(cells) - 1:
            from PySide6.QtGui import QColor

            cell.setForeground(QColor(COLORS[level]))
        t.setItem(j, k, cell)


class Meter(QFrame):
    """Цветовая шкала, вклад методов и пояснения к оценке."""

    def __init__(self, analyzer, full=True):
        super().__init__()
        self.analyzer = analyzer
        self.setObjectName("meter")
        self.full = full
        layout = QVBoxLayout(self)
        layout.setContentsMargins(15, 12, 15, 12)
        layout.setSpacing(7)
        self.title = label("Оценка стойкости", "sub")
        self.value = label("", "small")
        self.bars = [QFrame() for _ in range(5)]
        for bar in self.bars:
            bar.setFixedHeight(6)
        self.methods = label("", "small", True)
        self.detail = label("", "small", True)
        self.note = label("", "muted", True)
        fill(
            self,
            row(self.title, 1, self.value),
            row(*self.bars),
            self.methods,
            self.detail,
            self.note,
        )
        self.show_score("")

    def show_score(self, p, title="", login="", remote=False):
        for bar in self.bars:
            bar.setStyleSheet("background:#dae4e7;border-radius:3px")
        self.title.setStyleSheet("")
        for lab in (self.methods, self.note, self.detail, self.value):
            lab.hide()
        if not p:
            self.title.setText("Оценка стойкости")
            return
        s = self.analyzer.score(p, title, login, self.full, remote)
        color = COLORS[s.level]
        for bar in self.bars[: s.level + 1]:
            bar.setStyleSheet(f"background:{color};border-radius:3px")
        self.title.setStyleSheet("color:" + color)
        self.title.setText(LEVELS[s.level])
        self.value.setText(f"{len(p)} симв.    {s.bits:.1f} бит*")
        self.value.show()
        ml = "недоступна" if s.ml is None else f"{LEVELS[s.ml]} ({max(s.probs):.0%})"
        self.methods.setText(f"Словарь — {LEVELS[s.dictionary]}     •     Модель — {ml}")
        self.methods.show()
        if self.full:
            lines = [f"Оценка log₁₀ числа попыток ≈ {s.log10:.1f}"]
            if s.probs:
                lines.append(
                    "Вероятности по классам    "
                    + "    ".join(f"{i} → {v:.1%}" for i, v in enumerate(s.probs))
                )
            if s.factors:
                lines.append("Влиятельные признаки — " + ", ".join(s.factors).lower())
            self.detail.setText("\n".join(lines))
            self.detail.show()
        self.note.setText(
            " ".join(s.warnings if self.full else s.warnings[:2])
            or (
                "Используйте уникальный пароль для каждого сервиса."
                if s.level >= 3
                else "Увеличьте длину или используйте генератор."
            )
        )
        self.note.show()


STYLE = """
QWidget {font:14px 'Segoe UI'; color:#183448;}
QMainWindow,QDialog,QFrame#root {background:#f3f6f9;}
QFrame#rail {background:#102e41;border-radius:0;}
QFrame#card,QFrame#meter {background:white;border:1px solid #dfe7ea;border-radius:14px;}
QFrame#meter {background:#f6fafb;border-radius:10px;}
QLabel {background:transparent;}
QLabel#brand {color:white;font-size:23px;font-weight:700;}
QLabel#pale {color:#b4d2d7;font-size:13px;}
QLabel#hero {font-size:30px;font-weight:700;color:white;}
QLabel#title {font-size:26px;font-weight:700; color:#122f43;}
QLabel#sub {font-size:16px;font-weight:600;}
QLabel#muted {font-size:13px;color:#516c7d;}
QLabel#small {font-size:13px;color:#385767;}
QLabel#green {font-size:13px;color:#00715e;font-weight:600;}
QLabel#warn {font-size:13px;color:#ac4026;font-weight:600;}
QPushButton {background:white;border:1px solid #cad9df;border-radius:8px;padding:8px 13px;font-weight:600;min-height:19px;}
QPushButton:hover {background:#e8f4f3;border-color:#84bdb3;}
QPushButton:pressed {background:#d7eae9;}
QPushButton:disabled {color:#8499a5;background:#edf2f4;border-color:#e3eaed;}
QPushButton#primary {background:#087c6c;color:white;border:1px solid #087c6c;}
QPushButton#primary:hover {background:#006858;}
QPushButton#danger {color:#b32b46;}
QPushButton#primary:disabled {background:#829d9b;border-color:#829d9b;}
QPushButton#nav,QPushButton#active {text-align:left;padding:11px 12px;border:0;color:#d7e6ea;background:transparent;font-weight:500;}
QPushButton#active {color:white;background:#185262;font-weight:600;}
QPushButton#nav:hover {background:#1f4559;}
QLineEdit,QComboBox,QSpinBox,QPlainTextEdit {background:#fff;border:1px solid #c8d8df;border-radius:7px;min-height:22px;padding:7px 10px;selection-background-color:#097968;}
QLineEdit:focus,QComboBox:focus,QPlainTextEdit:focus,QSpinBox:focus {border:1px solid #0b9580;}
QCheckBox {spacing:8px;min-height:24px;}
QTableWidget {border:1px solid #dee7eb;border-radius:10px;background:white;alternate-background-color:#f8fafc;selection-background-color:#d8f2ed;selection-color:#154238;padding:3px;}
QTableWidget::item {padding:6px;}
QHeaderView::section {background:white;font-weight:600;color:#526e80;border:0;border-bottom:1px solid #e1eaef;padding:10px 6px;}
QScrollArea,QScrollArea > QWidget > QWidget {border:0;background:#f3f6f9;}
"""
