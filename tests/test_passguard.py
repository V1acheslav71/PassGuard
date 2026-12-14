"""Регрессии криптографического слоя, анализа, транзакций и интерфейса."""

import os
import sqlite3
import time
from unittest.mock import patch

import pytest
from cryptography.exceptions import InvalidTag
from gostcrypto import gosthash, gostpbkdf
from hypothesis import given, settings
from hypothesis import strategies as st

from main import integrity
from pg.analysis import SETS, Analyzer, digest, features, generate, online, phrase
from pg.crypto import AES, GOST, Cipher, derive, streebog
from pg.vault import CONFIG, FIELDS, Journal, Problem, Vault, check, config, parse_csv

os.environ["QT_QPA_PLATFORM"] = "offscreen"
if os.name == "nt":
    os.environ["QT_QPA_FONTDIR"] = "C:/Windows/Fonts"


@pytest.fixture(scope="session")
def analyzer():
    assert not integrity()
    return Analyzer()


@pytest.fixture(autouse=True)
def fast(monkeypatch):
    monkeypatch.setattr("pg.vault.calibrate", lambda profile: 10000 if profile == GOST else 3)


def master(a):
    for _ in range(50):
        p = generate()[0]
        if a.score(p).level >= 3:
            return p
    pytest.fail("Ошибка генератора")


def record(p):
    return dict.fromkeys(FIELDS, "") | {
        "title": "Университет",
        "url": "https://example.org",
        "password": p,
        "login": "Студент",
        "tags": "Тула",
        "group": "Учёба",
    }


def test_mgm_rfc9058():
    h = bytes.fromhex
    cipher = Cipher(
        h("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef"), GOST
    )
    iv = h("1122334455667700ffeeddccbbaa9988")
    assert cipher.e(iv) == h("7f679d90bebc24305a468d42b9d4edcd")
    aad = b"".join(bytes([x]) * 8 for x in (2, 1, 4, 3)) + b"\xea" + b"\x05" * 8
    p = iv + h(
        "00112233445566778899aabbcceeff0a112233445566778899aabbcceeff0a002233445566778899aabbcceeff0a0011aabbcc"
    )
    c = h(
        "a9757b8147956e9055b8a33de89f42fc8075d2212bf9fd5bd3f7069aadc16b39497ab15915a6ba85936b5d0ea9f6851cc60c14d4d3f883d0ab94420695c76deb2c7552"
    )
    tag = h("cf5d656f40c34f5c46e8bb0e29fcdb4c")
    assert cipher.stream(iv, p) == c
    assert cipher.tag(iv, c, aad) == tag
    assert cipher.open(iv + c + tag, aad) == p


def test_gcm_vector():
    cipher = Cipher(bytes(32), AES)
    assert cipher.open(
        bytes(12)
        + bytes.fromhex("cea7403d4d606b6e074ec5d3baf39d18d0d1c8a799996bf0265b98b5d48ab919"),
        b"",
    ) == bytes(16)


@pytest.mark.parametrize("bits", [256, 512])
@pytest.mark.parametrize("length", [0, 1, 63, 64, 65, 257])
def test_hash(bits, length):
    data = os.urandom(length)
    assert streebog(data, bits) == gosthash.new("streebog" + str(bits), data=data).digest()


@pytest.mark.parametrize("s", ["Учебный пример", "A" * 80])
def test_kdf(s):
    salt = os.urandom(16)
    import hmac

    def st512(data=b""):
        return gosthash.new("streebog512", data=data)

    u = salt + b"\x00\x00\x00\x01"
    acc = 0
    for _ in range(3):
        u = hmac.new(s.encode(), u, st512).digest()
        acc ^= int.from_bytes(u, "big")
    result = derive(s, salt, GOST, 3)
    assert result == acc.to_bytes(64, "big")[:32]
    if len(s.encode()) <= 64:
        assert result == gostpbkdf.new(s.encode(), salt=bytearray(salt), counter=3).derive(32)


@pytest.mark.parametrize("profile", [GOST, AES])
def test_authentication(profile):
    c = Cipher(os.urandom(32), profile)
    blob = c.seal(b"data", b"key1")
    assert c.seal(b"data", b"key1") != blob
    assert c.open(blob, b"key1") == b"data"
    with pytest.raises(InvalidTag):
        c.open(blob, b"key2")
    with pytest.raises(InvalidTag):
        c.open(blob[:-1] + bytes([blob[-1] ^ 1]), b"key1")
    c.clear()
    assert not any(c.key + c.schedule)


@settings(max_examples=80)
@given(st.integers(8, 128), st.sets(st.integers(0, 5), min_size=1))
def test_generator(n, groups):
    p, h = generate(n, groups)
    assert len(p) == n and h > 0 and not set("01lIOoОо").intersection(p)
    assert all(set(p).intersection(SETS[i]) for i in groups)


def test_analyzer(analyzer):
    for lang in ("ru", "en"):
        words = analyzer.words[lang]
        assert len(set(words)) >= 7776
        assert len(phrase(words, 12, "_")[0].split("_")) == 12
    assert len(analyzer.ranks) == 100000
    for p in ["123456", "password", "qwerty", "1234567", "P@ssw0rd!", "йцукен"]:
        assert analyzer.score(p).level < 2
    for bad in ["", "q" * 257, None]:
        with pytest.raises(ValueError):
            features(bad)
    for n in (1, 129):
        with pytest.raises(ValueError):
            generate(n)
    with pytest.raises(ValueError):
        phrase([], 4, " ")
    with pytest.raises(ValueError):
        analyzer.master("123456789012")
    s = analyzer.score("password")
    assert (
        s.breach
        and s.rank
        and len(s.probs) == 5
        and sum(s.probs) == pytest.approx(1, abs=1e-5)
    )
    assert analyzer.score(master(analyzer), remote=True).level < 2
    assert analyzer.score("учёба-2022!!", "учёба").level < 2
    weak = Analyzer({"model.onnx", "bloom.bin", "ru.txt"})
    assert weak.score("password").ml is None
    with pytest.raises(ValueError):
        weak.master("123")


def test_online_mock():
    p = generate()[0]
    value = digest(p).hex().upper()
    with patch("pg.analysis.http.client.HTTPSConnection") as ctor:
        conn = ctor.return_value
        response = conn.getresponse.return_value
        response.status = 200
        response.read.return_value = (value[5:] + ":2\r\n").encode()
        assert online(p) == 2
        assert conn.request.call_args.args == ("GET", "/range/" + value[:5])
        response.status = 403
        with pytest.raises(OSError):
            online(p)
        conn.close.assert_called()


@pytest.mark.parametrize("profile", [GOST, AES])
def test_roundtrip(tmp_path, analyzer, profile):
    v = Vault(tmp_path, analyzer)
    p = master(analyzer)
    v.create(p, profile)
    item = record("123456")
    i = v.save(item)
    j = v.save(item)
    assert v.search("тула", "Учёба", 0) == [i, j]
    report = v.audit()
    assert len(report) == 2 and "Повтор" in report[i]
    out = tmp_path / "audit.html"
    v.html(out, report)
    assert "Университет" not in out.read_text("utf8")
    v.delete(j)
    for k in range(7):
        item["password"] = generate()[0]
        v.save(item, i)
    assert len(v.history(i)) == 5 and len(list(v.backups.glob("*.pgvault"))) == 5
    new = master(analyzer)
    before = v.db.execute("SELECT * FROM entries").fetchall()
    v.change(p, new)
    assert before == v.db.execute("SELECT * FROM entries").fetchall()
    path = tmp_path / "backup.pgvault"
    v.backup(path)
    v.lock()
    assert not v.items and not v.cipher
    for file in tmp_path.rglob("*"):
        if file.is_file():
            assert not any(
                txt.encode() in file.read_bytes()
                for txt in (p, new, item["password"], item["title"])
            )
    with pytest.raises(Problem):
        v.unlock(p)
    v.unlock(new)
    assert v.password(i) == item["password"]
    v.delete(i)
    v.lock()
    with pytest.raises(Problem):
        v.restore(path, p)
    v.restore(path, new)
    v.unlock(new)
    assert v.password(i) == item["password"]
    v.configure(CONFIG | {"idle": 3, "online": True})
    v.lock()
    v = Vault(tmp_path, analyzer)
    assert v.cfg["idle"] == 3 and v.journal.valid


def test_lockout(tmp_path, analyzer):
    v = Vault(tmp_path, analyzer)
    p = master(analyzer)
    v.create(p, AES)
    v.lock()
    for _ in range(5):
        with pytest.raises(Problem):
            v.unlock("неверный")
    v = Vault(tmp_path, analyzer)
    assert 898 <= v.journal.remaining() <= 900
    with pytest.raises(Problem):
        v.unlock(p)
    with patch("pg.vault.time.time", return_value=time.time() + 901):
        v.unlock(p)
    v.lock()
    path = v.journal.path
    raw = path.read_bytes()
    path.write_bytes(raw.replace("Вход".encode(), "Тест".encode()))
    assert not Journal(tmp_path).valid


def test_csv(tmp_path, analyzer):
    v = Vault(tmp_path, analyzer)
    p = master(analyzer)
    v.create(p, AES)
    src = tmp_path / "sample.csv"
    src.write_text(
        "name,url,username,password\nsite,example.org,user,secret\n", encoding="utf-8-sig"
    )
    assert v.import_csv(src) == 1
    target = tmp_path / "open.csv"
    with pytest.raises(Problem):
        v.export_csv(target, p, False)
    with pytest.raises(Problem):
        v.export_csv(target, "wrong", True)
    assert not target.exists()
    v.export_csv(target, p, True)
    assert parse_csv(target) == parse_csv(src)
    src.write_text("name,password\nok,test\nbad\n")
    with pytest.raises(Problem):
        v.import_csv(src)
    assert len(v.items) == 1
    for bad in [
        "no,headers",
        "name,name,password\n",
        "name,password\n",
        "title,password\nfoo,\n",
    ]:
        src.write_text(bad)
        with pytest.raises(Problem):
            parse_csv(src)
    with pytest.raises(Problem):
        check(record("test") | {"url": "file:///local"})
    with pytest.raises(Problem):
        config(CONFIG | {"idle": 0})
    v.lock()
    with pytest.raises(sqlite3.DatabaseError):
        v.restore(src, p)


def test_gui(tmp_path, analyzer):
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QLineEdit, QPushButton

    from pg.style import STYLE
    from pg.ui import Window

    app = QApplication.instance() or QApplication([])
    app.setStyleSheet(STYLE)
    v = Vault(tmp_path, analyzer)
    w = Window(v)
    w.show()
    app.processEvents()
    p = master(analyzer)
    w.entry.setText(p)
    next(f for f in w.findChildren(QLineEdit) if "Повторите" in f.placeholderText()).setText(p)
    w.submit.click()
    app.processEvents()
    assert v.cipher

    def save():
        d = app.activeModalWidget()
        d.findChildren(QLineEdit)[0].setText("Сервис")
        next(b for b in d.findChildren(QPushButton) if b.text() == "Сохранить").click()

    QTimer.singleShot(30, save)
    w.edit(initial=generate()[0])
    assert len(v.items) == 1
    for i in range(7):
        w.go(i)
        app.processEvents()
        if i == 2:
            w.page.findChild(QLineEdit).setText("пароль")
    w.copy("clipboard sample")
    assert app.clipboard().text() == "clipboard sample"
    w.clear_clip()
    assert not app.clipboard().text()
    w.copy("clipboard sample")
    app.clipboard().setText("another")
    w.clear_clip()
    assert app.clipboard().text() == "another"
    w.activity -= 301
    w.tick()
    assert not v.cipher
    w.entry.setText(p)
    w.submit.click()
    w.screen_lock(True)
    assert not v.cipher
    w.close()


def test_exit_after_unlock(tmp_path, analyzer):
    """После удаления формы входа и выхода поздний тик не обращается к ней."""
    from PySide6.QtCore import QEvent
    from PySide6.QtWidgets import QApplication
    from shiboken6 import isValid

    from pg.ui import Window

    app = QApplication.instance() or QApplication([])
    v = Vault(tmp_path, analyzer)
    password = master(analyzer)
    v.create(password, AES)
    v.lock()
    w = Window(v)
    w.show()
    login_form = w.centralWidget()
    v.unlock(password)
    w.dashboard()
    app.sendPostedEvents(None, QEvent.DeferredDelete)
    assert not isValid(login_form)
    assert w.clock.isActive()
    w.close()
    w.tick()
    assert not w.clock.isActive()
    assert not v.cipher and v.db is None


def test_restart_after_exit(tmp_path, monkeypatch):
    """Два полных цикла запуска и выхода на отдельном тестовом профиле."""
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication

    import main
    from pg.ui import Window

    app = QApplication.instance() or QApplication([])
    monkeypatch.setattr(main, "QApplication", lambda args: app)
    monkeypatch.setattr(main.QStandardPaths, "writableLocation", lambda _: str(tmp_path))
    original = Window.show
    lock_present = []

    def show(self):
        original(self)
        lock_present.append((tmp_path / "session.lock").exists())
        QTimer.singleShot(30, self.close)

    monkeypatch.setattr(Window, "show", show)
    previous_mask = os.umask(0o077)
    try:
        for _ in range(2):
            timeout = QTimer()
            timeout.setSingleShot(True)
            timeout.timeout.connect(lambda: app.exit(9))
            timeout.start(10000)
            with patch("sys.excepthook"):
                assert main.main() == 0
            timeout.stop()
            assert not (tmp_path / "session.lock").exists()
            assert not (tmp_path / "errors.log").exists()
        assert lock_present == [True, True]
    finally:
        os.umask(previous_mask)


def test_metadata_integrity(tmp_path, analyzer):
    v = Vault(tmp_path, analyzer)
    p = master(analyzer)
    v.create(p, AES)
    a = v.save(record(generate()[0]))
    b = v.save(record(generate()[0]) | {"group": "Дополнительная"})
    with v.db:
        v.db.execute(
            "UPDATE entries SET gid=(SELECT gid FROM entries WHERE id=?) WHERE id=?", (b, a)
        )
    v.lock()
    with pytest.raises(InvalidTag):
        v.unlock(p)
    assert not v.cipher and not v.items


def test_journal_cut(tmp_path):
    journal = Journal(tmp_path)
    journal.log("Инициализация")
    journal.log("Вход")
    journal.path.write_bytes(journal.path.read_bytes().splitlines(keepends=True)[0])
    assert not Journal(tmp_path).valid


def stored_rows(v):
    """Снимок зашифрованных полей для сравнения до и после транзакции."""
    return [
        v.db.execute(query).fetchall()
        for query in (
            "SELECT id,profile,salt,wrapped FROM vault",
            "SELECT id,label FROM groups",
            "SELECT id,metadata,secret FROM entries",
            "SELECT eid,token,secret FROM history ORDER BY rowid",
        )
    ]


def test_profile_roundtrip(tmp_path, analyzer):
    """Проверка смены обоих профилей, сохранности истории и прежних копий."""
    v = Vault(tmp_path, analyzer)
    pw = master(analyzer)
    v.create(pw, GOST)
    item = record(generate()[0]) | {"note": "Пример\nдва", "tags": "один, два"}
    i = v.save(item)
    for _ in range(6):
        item["password"] = generate()[0]
        v.save(item, i)
    j = v.save(record(generate()[0]) | {"group": "Вторая"})
    v.configure(CONFIG | {"idle": 9})
    expected = (v.items.copy(), v.groups.copy(), v.password(i), v.password(j), v.history(i))
    assert len(expected[-1]) == 5
    for target in (AES, GOST):
        old = v.cipher
        before = stored_rows(v)
        assert list(v.profile_change_steps(pw, target))[-1] == (9, 9)
        after = stored_rows(v)
        assert old.profile is None and not any(old.key) and not any(old.schedule)
        assert v.cipher.profile == target and v.password(i) == item["password"]
        for first, last in zip(before, after, strict=True):
            for a, b in zip(first, last, strict=True):
                assert a[0] == b[0]
                assert all(x != y for x, y in zip(a, b) if isinstance(x, bytes))
        v.lock()
        v = Vault(tmp_path, analyzer)
        v.unlock(pw)
        assert v.cipher.profile == target and v.journal.valid and v.cfg["idle"] == 9
        assert (v.items, v.groups, v.password(i), v.password(j), v.history(i)) == expected
    v.lock()
    copies = sorted(v.backups.glob("before-profile-*.pgvault"))
    assert len(copies) == 2
    for copy, previous in zip(copies, (GOST, AES)):
        assert pw.encode() not in copy.read_bytes()
        assert item["password"].encode() not in copy.read_bytes()
        v.restore(copy, pw)
        v.unlock(pw)
        assert v.cipher.profile == previous
        assert (v.items, v.groups, v.password(i), v.password(j), v.history(i)) == expected
        v.lock()


def test_profile_failures(tmp_path, analyzer):
    """Отклоняет неверный ввод, отмену и недоступную резервную копию."""
    v = Vault(tmp_path, analyzer)
    pw = master(analyzer)
    v.create(pw, AES)
    i = v.save(record(generate()[0]))
    before = stored_rows(v)
    for password, target in [(pw, AES), (pw, "invalid"), ("wrong", GOST)]:
        with pytest.raises(Problem):
            list(v.profile_change_steps(password, target))
    assert v.journal.attempts == 1
    with patch.object(v, "backup", side_effect=OSError):
        with pytest.raises(Problem, match="копию"):
            list(v.profile_change_steps(pw, GOST))
    assert not list(v.backups.glob("before-profile-*"))
    steps = v.profile_change_steps(pw, GOST)
    assert [next(steps), next(steps), next(steps)] == [(0, 0), (0, 2), (2, 2)]
    steps.close()
    assert v.cipher.profile == AES and stored_rows(v) == before
    v.lock()
    v.unlock(pw)
    assert v.password(i) and v.cipher.profile == AES
    v.lock()


def test_profile_broken_history(tmp_path, analyzer):
    """Ошибка тега последнего поля откатывает уже обработанные записи."""
    v = Vault(tmp_path, analyzer)
    pw = master(analyzer)
    v.create(pw, GOST)
    i = v.save(record(generate()[0]))
    secret = generate()[0]
    v.save(record(secret), i)
    with v.db:
        v.db.execute("UPDATE history SET secret=zeroblob(48)")
    before = stored_rows(v)
    with pytest.raises(InvalidTag):
        list(v.profile_change_steps(pw, AES))
    assert stored_rows(v) == before and v.cipher.profile == GOST
    v.lock()
    v.unlock(pw)
    assert v.password(i) == secret
    v.lock()


def test_profile_snapshot_warning(tmp_path, analyzer):
    """Сбой обычной копии после фиксации не отменяет состоявшуюся смену."""
    v = Vault(tmp_path, analyzer)
    pw = master(analyzer)
    v.create(pw, AES)
    secret = generate()[0]
    with v.db:
        groups = {}
        for _ in range(65):
            i, _ = v._save(record(secret), None, groups)
    v.lock()
    v.unlock(pw)
    with patch.object(v, "snapshot", side_effect=Problem("Нет места")):
        steps = v.profile_change_steps(pw, GOST)
        assert list(next(steps) for _ in range(5)) == [
            (0, 0),
            (0, 66),
            (32, 66),
            (64, 66),
            (66, 66),
        ]
        with pytest.raises(StopIteration) as done:
            next(steps)
        assert "Профиль изменён" in done.value.value
    v.lock()
    v.unlock(pw)
    assert v.cipher.profile == GOST and v.password(i) == secret
    assert len(v.items) == 65 and len(list(v.backups.glob("before-profile-*"))) == 1
    v.lock()


@pytest.mark.parametrize("cancel", [True, False])
def test_profile_ui(tmp_path, analyzer, cancel):
    """Смена из настроек, в том числе блокировка при незавершённой операции."""
    from PySide6.QtCore import QTimer
    from PySide6.QtWidgets import QApplication, QLabel, QLineEdit, QPushButton

    from pg.ui import PROFILES, Window

    app = QApplication.instance() or QApplication([])
    v = Vault(tmp_path, analyzer)
    pw = master(analyzer)
    v.create(pw, AES)
    w = Window(v)
    w.dashboard()
    w.go(6)
    w.show()
    app.processEvents()
    started = []

    def submit():
        d = app.activeModalWidget()
        entry = d.findChild(QLineEdit)
        button = next(b for b in d.findChildren(QPushButton) if b.text() == "Сменить профиль")
        entry.setText(pw if cancel else "неверно")
        button.click()
        started.append(True)
        if cancel:
            QTimer.singleShot(25, w.lock)
        else:

            def retry():
                if not d.isVisible():
                    return
                if not entry.isVisible():
                    QTimer.singleShot(20, retry)
                    return
                started.append(v.journal.attempts == 1 and not entry.text())
                entry.setText(pw)
                button.click()

            QTimer.singleShot(20, retry)

    watchdog = QTimer()
    watchdog.setSingleShot(True)
    watchdog.timeout.connect(w.lock)
    watchdog.start(8000)
    QTimer.singleShot(30, submit)
    next(
        b for b in w.page.findChildren(QPushButton) if b.text() == "Сменить профиль шифрования"
    ).click()
    watchdog.stop()
    assert started and not w.profile_dialog
    if cancel:
        assert not v.cipher
        v.unlock(pw)
        assert v.cipher.profile == AES
    else:
        assert started == [True, True] and v.cipher.profile == GOST
        assert w.status.text() == "Кузнечик / MGM"
        assert PROFILES[GOST] in [t.text() for t in w.page.findChildren(QLabel)]
    w.close()
