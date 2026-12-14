"""Точка входа PassGuard."""

import csv
import json
import os
import sqlite3
import sys
import time
from pathlib import Path

from cryptography.exceptions import InvalidTag
from PySide6.QtCore import QLibraryInfo, QLocale, QLockFile, QStandardPaths, QTranslator
from PySide6.QtWidgets import QApplication, QMessageBox

from pg.analysis import DATA, ROOT, Analyzer


def integrity():
    """Проверяет код и возвращает список недоступных компонентов анализа."""
    from pg.crypto import streebog

    info = json.loads((DATA / "manifest.json").read_bytes())

    def match(path, expected):
        return path.is_file() and streebog(path.read_bytes()).hex() == expected

    if getattr(sys, "frozen", False):
        valid = match(Path(sys.executable), info["executable"])
    else:
        valid = all(match(ROOT / name, value) for name, value in info["sources"].items())
    if not valid:
        raise RuntimeError("Нарушена целостность программы.")
    return {name for name, value in info["assets"].items() if not match(DATA / name, value)}


def main():
    os.umask(0o077)
    app = QApplication(sys.argv)
    app.setApplicationName("PassGuard")
    QLocale.setDefault(QLocale("ru_RU"))
    tr = QTranslator()
    if tr.load("qtbase_ru", QLibraryInfo.path(QLibraryInfo.TranslationsPath)):
        app.installTranslator(tr)
    app.setStyle("Fusion")
    if sys.argv[1:] == ["--check"]:
        from tempfile import TemporaryDirectory

        from pg.style import STYLE
        from pg.ui import Window
        from pg.vault import Vault

        app.setStyleSheet(STYLE)
        if integrity():
            return 2
        with TemporaryDirectory() as test_home:
            w = Window(Vault(Path(test_home), Analyzer()))
            ok = w.a.score("123456").level <= 1 and w.a.model is not None
            w.close()
        return 0 if ok else 3
    home = Path(QStandardPaths.writableLocation(QStandardPaths.AppLocalDataLocation))
    home.mkdir(mode=0o700, parents=True, exist_ok=True)
    guard = QLockFile(str(home / "session.lock"))
    if not guard.tryLock(0):
        if guard.error() == QLockFile.LockError.LockFailedError:
            message = "PassGuard уже запущен. Переключитесь на открытое окно через Alt+Tab."
        else:
            message = (
                "Не удалось открыть профиль PassGuard. Проверьте права на каталог приложения."
            )
        QMessageBox.warning(None, "PassGuard", message)
        return 1
    try:
        bad = integrity()
        from pg.style import STYLE
        from pg.ui import Window
        from pg.vault import Problem, Vault

        app.setStyleSheet(STYLE)
        vault = Vault(home, Analyzer(bad))
        window = Window(vault)
        window.closed.connect(app.quit)
    except Exception:
        QMessageBox.critical(
            None,
            "PassGuard",
            "Не удалось проверить компоненты или открыть профиль. Восстановите файлы программы из доверенной копии.",
        )
        if not getattr(sys, "frozen", False):
            raise
        return 1

    def report(kind, error, tb):
        msg = "Операция не выполнена. Проверьте данные и доступ к файлу."
        if isinstance(error, (Problem,)) or (
            kind is ValueError
            and tb
            and str(error).startswith(
                ("Выберите", "Введите", "Проверьте", "Нужны", "Для назначения")
            )
        ):
            msg = str(error)
        elif isinstance(error, (InvalidTag, sqlite3.Error)):
            msg = "Не удалось проверить хранилище. Восстановите исправную резервную копию на экране входа."
        elif isinstance(error, (csv.Error, UnicodeError)):
            msg = "Не удалось прочитать файл. Проверьте формат CSV и кодировку UTF-8."
        elif isinstance(error, FileExistsError):
            msg = "Файл уже существует. Выберите новое имя."
        elif isinstance(error, OSError):
            msg = "Ошибка ввода-вывода. Проверьте доступность файла или сервиса."
        try:
            while tb and tb.tb_next:
                tb = tb.tb_next
            with (home / "errors.log").open("a", encoding="utf8") as f:
                print(
                    int(time.time()),
                    kind.__name__,
                    tb.tb_frame.f_code.co_name if tb else "",
                    tb.tb_lineno if tb else 0,
                    file=f,
                )
            vault.log("Ошибка операции", ok=False)
        except OSError:
            msg += " Не удалось обновить журнал."
        if not window.closing:
            QMessageBox.warning(app.activeModalWidget() or window, "PassGuard", msg)

    sys.excepthook = report
    window.show()
    try:
        return app.exec()
    finally:
        guard.unlock()


if __name__ == "__main__":
    sys.exit(main())
