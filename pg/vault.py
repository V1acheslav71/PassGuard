"""SQLite, раздельное шифрование метаданных и секретов, журнал и копии."""

import csv
import hmac
import html
import io
import json
import os
import secrets
import sqlite3
import time
from collections import Counter
from contextlib import closing
from pathlib import Path
from urllib.parse import urlsplit

from cryptography.exceptions import InvalidTag

from .crypto import AES, GOST, Cipher, calibrate, derive, wipe

LIMIT = 50 * 1024 * 1024
FIELDS = {
    "title": 160,
    "url": 2048,
    "login": 320,
    "password": 256,
    "note": 4096,
    "group": 100,
    "tags": 500,
}
CONFIG = {"idle": 5, "clipboard": 30, "minimize": True, "age": 365, "online": False}
SCHEMA = """
CREATE TABLE vault(id TEXT PRIMARY KEY, version INTEGER, profile TEXT, rounds INTEGER, salt BLOB, wrapped BLOB);
CREATE TABLE groups(id TEXT PRIMARY KEY, label BLOB);
CREATE TABLE entries(id TEXT PRIMARY KEY, metadata BLOB, secret BLOB, gid TEXT REFERENCES groups(id));
CREATE TABLE history(eid TEXT REFERENCES entries(id) ON DELETE CASCADE, token TEXT PRIMARY KEY, secret BLOB);
"""


class Problem(ValueError):
    """Сообщение без секретов, пригодное для показа пользователю."""


def check(record):
    """Проверяет поля перед шифрованием или импортом записи."""
    if not isinstance(record, dict) or set(record) != set(FIELDS):
        raise Problem("Неверный набор полей.")
    for name, value in record.items():
        if (
            not isinstance(value, str)
            or len(value) > FIELDS[name]
            or any(ord(c) < 32 and not (name == "note" and c in "\r\n\t") for c in value)
        ):
            raise Problem("Недопустимый символ или слишком длинное поле.")
    if not record["title"].strip() or not record["password"]:
        raise Problem("Введите название и пароль.")
    if record["url"]:
        try:
            u = urlsplit(
                record["url"] if "://" in record["url"] else "https://" + record["url"]
            )
            if (
                u.scheme not in ("https", "http", "ftp", "android")
                or not u.hostname
                or any(s.isspace() for s in u.netloc)
                or u.password
                or u.port == 0
            ):
                raise ValueError()
        except ValueError as e:
            raise Problem("Проверьте адрес ресурса.") from e


def enc(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()


def atomic(path, data, overwrite=False):
    """Запись через временный файл в том же каталоге."""
    tmp = path.with_name("." + secrets.token_hex(12) + ".tmp")
    try:
        with tmp.open("xb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        if overwrite:
            os.replace(tmp, path)
        elif os.name == "nt":
            tmp.rename(path)
        else:
            os.link(tmp, path)
    finally:
        tmp.unlink(missing_ok=True)


def stamp(t):
    return time.strftime("%d.%m.%Y %H:%M", time.localtime(t))


def config(data):
    """Проверяет типы и диапазоны параметров безопасности."""
    if type(data) is not dict or set(data) != set(CONFIG):
        raise Problem("Ошибка настроек.")
    for key, lo, hi in [("idle", 1, 60), ("clipboard", 10, 120), ("age", 1, 3650)]:
        if type(data[key]) is not int or not lo <= data[key] <= hi:
            raise Problem("Параметр вне диапазона.")
    if any(type(data[k]) is not bool for k in ("minimize", "online")):
        raise Problem("Ошибка настроек.")
    return data


def parse_csv(path):
    """Проверяет весь файл до начала транзакции импорта."""
    if path.stat().st_size > LIMIT:
        raise Problem("Размер CSV превышает 50 МБ.")
    text = path.read_bytes().decode("utf-8-sig")
    reader = csv.reader(
        io.StringIO(text, newline=""),
        delimiter=";"
        if text.partition("\n")[0].count(";") > text.partition("\n")[0].count(",")
        else ",",
        strict=True,
    )
    names = next(reader, [])
    aliases = {
        "name": "title",
        "username": "login",
        "login_username": "login",
        "login_password": "password",
        "login_uri": "url",
        "notes": "note",
        "folder": "group",
        "название": "title",
        "логин": "login",
        "пароль": "password",
        "группа": "group",
        "заметка": "note",
        "теги": "tags",
        "адрес": "url",
    }
    names = [aliases.get(n.strip().lower(), n.strip().lower()) for n in names]
    if (
        len(names) > 80
        or len(set(names)) != len(names)
        or not {"title", "password"} <= set(names)
    ):
        raise Problem("В CSV нужны уникальные заголовки, название и пароль.")
    records = []
    for row in reader:
        if not row:
            continue
        if len(row) != len(names) or len(records) >= 10000:
            raise Problem("Неверная структура CSV или больше 10 000 строк.")
        values = dict(zip(names, row))
        record = {k: values.get(k, "") for k in FIELDS}
        check(record)
        records.append(record)
    if not records:
        raise Problem("В файле нет записей.")
    return records


class Journal:
    """Цепочка HMAC, включая попытки до открытия хранилища."""

    def __init__(self, home):
        f = home / "events.key"
        if not f.exists():
            atomic(f, secrets.token_bytes(32))
        self.key = f.read_bytes()
        self.path = home / "events.jsonl"
        self.head = home / "events.head"
        self.last = ""
        self.attempts = 0
        self.until = 0
        self.valid = True
        self.rows = []
        if self.path.exists():
            with self.path.open("rb") as stream:
                for line in stream:
                    try:
                        row, mac = json.loads(line)
                        if not hmac.compare_digest(self.mac(row), mac):
                            raise ValueError()
                        self.last = mac
                        self.apply(row)
                    except (ValueError, TypeError, IndexError):
                        self.valid = False
                        break

        if self.head.exists() and self.head.read_bytes() != self.last.encode():
            self.valid = False

    def apply(self, row):
        """Обновляет состояние блокировки по событию журнала."""
        when, event, ident, ok = row
        self.rows.append(row)
        if event == "Вход":
            if ok:
                self.attempts = 0
            else:
                self.attempts += 1
                if self.attempts >= 5:
                    self.until = when + 900
                    self.attempts = 0

    def mac(self, row):
        """Связывает новую запись журнала с предыдущей."""
        return hmac.digest(self.key, self.last.encode() + enc(row), "sha256").hex()

    def log(self, event, ident="", ok=True):
        """Добавляет событие и обновляет отдельную контрольную метку."""
        row = [int(time.time()), event, ident, ok]
        mac = self.mac(row)
        with self.path.open("ab") as out:
            out.write(enc([row, mac]) + b"\n")
        self.last = mac
        atomic(self.head, mac.encode(), True)
        self.apply(row)

    def remaining(self):
        """Возвращает длительность оставшейся блокировки в секундах."""
        return max(0, self.until - int(time.time()))


def connection(path, readonly=False):
    """Открывает рабочую БД или неподвижную копию только для чтения."""
    db = sqlite3.connect(
        path.resolve().as_uri() + ("?mode=ro&immutable=1" if readonly else "?mode=rw"),
        uri=True,
    )
    db.execute("PRAGMA trusted_schema=OFF")
    db.execute("PRAGMA foreign_keys=ON")
    db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 2 * 1024 * 1024)
    if not readonly:
        db.execute("PRAGMA journal_mode=WAL")
        db.execute("PRAGMA synchronous=FULL")
    return db


class Vault:
    """Одно локальное хранилище и его текущий сеанс доступа."""

    def __init__(self, home, analyzer):
        self.home = Path(home)
        self.home.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.path = self.home / "passguard.pgvault"
        self.backups = self.home / "backups"
        self.backups.mkdir(mode=0o700, exist_ok=True)
        self.analyzer = analyzer
        self.journal = Journal(self.home)
        self.log = self.journal.log
        self.settings = self.home / "settings.json"
        self.cfg = CONFIG.copy()
        if self.settings.exists():
            try:
                self.cfg = config(json.loads(self.settings.read_bytes()))
            except (ValueError, TypeError):
                self.log("Чтение настроек", ok=False)
        self.db = self.cipher = None
        self.items = {}
        self.groups = {}
        self.log("Контроль целостности", ok=not analyzer.bad and self.journal.valid)

    def configure(self, cfg):
        """Сохраняет проверенные параметры и регистрирует изменение."""
        config(cfg)
        atomic(self.settings, enc(cfg), True)
        if cfg["online"] != self.cfg["online"]:
            self.log(
                "Онлайн-проверка включена" if cfg["online"] else "Онлайн-проверка отключена"
            )
        self.cfg = cfg.copy()
        self.log("Настройки изменены")

    def header(self, pw, dek, profile, uid):
        """Формирует заголовок с солью и защищённым ключом данных."""
        rounds = calibrate(profile)
        salt = secrets.token_bytes(16)
        raw = derive(pw, salt, profile, rounds)
        wrap = Cipher(raw, profile)
        wipe(raw)
        try:
            aad = enc([1, uid, profile, rounds])
            wrapped = wrap.seal(bytes(dek), aad)
            if not hmac.compare_digest(wrap.open(wrapped, aad), dek):
                raise InvalidTag()
            return uid, 1, profile, rounds, salt, wrapped
        finally:
            wrap.clear()

    def create(self, pw, profile):
        """Создаёт хранилище в новом файле и открывает сеанс."""
        if self.path.exists() or profile not in (GOST, AES):
            raise Problem("Проверьте профиль и наличие хранилища.")
        self.analyzer.master(pw)
        key = bytearray(secrets.token_bytes(32))
        tmp = self.home / (secrets.token_hex(12) + ".tmp")
        try:
            header = self.header(pw, key, profile, secrets.token_hex(16))
            db = sqlite3.connect(tmp)
            try:
                db.executescript(SCHEMA)
                with db:
                    db.execute("INSERT INTO vault VALUES (?,?,?,?,?,?)", header)
            finally:
                db.close()
            if os.name == "nt":
                tmp.rename(self.path)
            else:
                os.link(tmp, self.path)
            self.log("Создание хранилища")
            self.attach(connection(self.path), Cipher(key, profile))
            self.snapshot()
        finally:
            wipe(key)
            tmp.unlink(missing_ok=True)

    def unwrap(self, db, pw):
        """Проверяет мастер-пароль по тегу зашифрованного DEK."""
        if self.journal.remaining():
            raise Problem("Вход временно заблокирован.")
        header = db.execute(
            "SELECT id,version,profile,rounds,salt,wrapped FROM vault LIMIT 2"
        ).fetchall()
        if len(header) != 1:
            raise Problem("Некорректный заголовок хранилища.")
        uid, v, profile, rounds, salt, blob = header[0]
        if (
            v != 1
            or not isinstance(uid, str)
            or len(uid) != 32
            or (profile == GOST and rounds < 10000)
        ):
            raise Problem("Формат хранилища не поддерживается.")
        key = derive(pw, salt, profile, rounds)
        wrap = Cipher(key, profile)
        wipe(key)
        try:
            dek = wrap.open(blob, enc([v, uid, profile, rounds]))
            self.log("Вход")
            return Cipher(dek, profile)
        except InvalidTag as e:
            self.log("Вход", ok=False)
            if self.journal.remaining():
                self.log("Временная блокировка", ok=False)
            raise Problem("Неверный мастер-пароль или повреждён ключ хранилища.") from e
        finally:
            wrap.clear()

    def unlock(self, pw):
        """Открывает сеанс только после успешной проверки ключа."""
        db = connection(self.path)
        try:
            self.attach(db, self.unwrap(db, pw))
        except Exception:
            db.close()
            raise

    def attach(self, db, cipher):
        """Загружает поисковые поля и группы, оставляя пароли зашифрованными."""
        self.cipher, self.db = cipher, db
        try:
            self.groups = {
                gid: self.read("group", gid, label)
                for gid, label in db.execute("SELECT id,label FROM groups")
            }
            self.items = {
                i: {**self.read("meta", [i, gid], data), "group": self.groups[gid]}
                for i, data, gid in db.execute("SELECT id,metadata,gid FROM entries")
            }
        except Exception:
            self.lock("Ошибка целостности")
            raise

    def lock(self, reason="Ручная блокировка"):
        """Завершает сеанс, освобождает дескрипторы и очищает изменяемые буферы."""
        if self.cipher:
            self.cipher.clear()
            self.cipher = None
            self.items.clear()
            self.groups.clear()
            self.db.close()
            self.db = None
            self.log(reason)

    def verify(self, pw):
        """Повторно проверяет мастер-пароль для текущего DEK."""
        test = self.unwrap(self.db, pw)
        try:
            if not hmac.compare_digest(self.cipher.key, test.key):
                raise InvalidTag()
        finally:
            test.clear()

    def change(self, old, new):
        """Защищает существующий DEK новым мастер-паролем."""
        self.verify(old)
        self.analyzer.master(new)
        uid = self.db.execute("SELECT id FROM vault").fetchone()[0]
        h = self.header(new, self.cipher.key, self.cipher.profile, uid)
        with self.db:
            self.db.execute("DELETE FROM vault")
            self.db.execute("INSERT INTO vault VALUES (?,?,?,?,?,?)", h)
        self.log("Смена мастер-пароля")
        self.snapshot()

    def _profile_backup(self):
        """Сохраняет отдельную проверенную копию вне ротации auto-*."""
        tmp = self.backups / (secrets.token_hex(12) + ".tmp")
        try:
            self.backup(tmp)
            if tmp.stat().st_size > LIMIT:
                raise Problem("Копия превышает 50 МиБ. Смена профиля отменена.")
            with closing(connection(tmp, True)) as copy:
                if (
                    copy.execute("PRAGMA quick_check").fetchone() != ("ok",)
                    or copy.execute("PRAGMA foreign_key_check").fetchone()
                ):
                    raise Problem("Копия не прошла проверку. Смена профиля отменена.")
            tmp.rename(self.backups / f"before-profile-{time.time_ns()}.pgvault")
        except (OSError, sqlite3.Error) as e:
            raise Problem(
                "Не удалось создать или проверить резервную копию. Профиль не изменён."
            ) from e
        finally:
            tmp.unlink(missing_ok=True)

    def _reencrypt(self, dest, cipher):
        """Читает исходные строки через сеанс, пишет только в транзакцию dest."""

        def convert(kind, ident, blob):
            aad = enc([1, kind, ident])
            data = self.cipher.open(blob, aad)
            sealed = cipher.seal(data, aad)
            if not hmac.compare_digest(cipher.open(sealed, aad), data):
                raise InvalidTag()
            return sealed

        for gid, label in self.db.execute("SELECT id,label FROM groups"):
            dest.execute(
                "UPDATE groups SET label=? WHERE id=?", (convert("group", gid, label), gid)
            )
            yield
        for i, meta, secret, gid in self.db.execute(
            "SELECT id,metadata,secret,gid FROM entries"
        ):
            dest.execute(
                "UPDATE entries SET metadata=?,secret=? WHERE id=?",
                (convert("meta", [i, gid], meta), convert("secret", i, secret), i),
            )
            yield
        for eid, token, blob in self.db.execute("SELECT eid,token,secret FROM history"):
            dest.execute(
                "UPDATE history SET secret=? WHERE token=?",
                (convert("past", eid + token, blob), token),
            )
            yield

    def profile_change_steps(self, pw, profile):
        """Меняет профиль по шагам. Закрытие итератора до фиксации отменяет запись."""
        old = self.cipher
        if not old or profile not in (GOST, AES) or profile == old.profile:
            raise Problem("Выберите другой профиль в открытом хранилище.")
        if not pw:
            raise Problem("Введите текущий мастер-пароль.")
        self.verify(pw)
        yield 0, 0
        new = Cipher(secrets.token_bytes(32), profile)
        try:
            # Отдельное соединение удерживает блокировку записи даже при создании
            # копии. Читающий сеанс в режиме WAL видит исходное состояние.
            with closing(connection(self.path)) as dest, dest:
                dest.execute("BEGIN IMMEDIATE")
                self._profile_backup()
                uid = dest.execute("SELECT id FROM vault").fetchone()[0]
                header = self.header(pw, new.key, profile, uid)
                del pw
                total = dest.execute(
                    "SELECT (SELECT count(*) FROM groups) + (SELECT count(*) FROM entries)"
                    " + (SELECT count(*) FROM history)"
                ).fetchone()[0]
                yield 0, total
                for n, _ in enumerate(self._reencrypt(dest, new), 1):
                    if n % 32 == 0 or n == total:
                        yield n, total
                dest.execute("DELETE FROM vault")
                dest.execute("INSERT INTO vault VALUES (?,?,?,?,?,?)", header)
            self.cipher = new
            old.clear()
        finally:
            if self.cipher is not new:
                new.clear()

        try:
            self.log("Смена профиля шифрования", profile)
            self.snapshot()
        except (OSError, Problem, sqlite3.Error):
            return (
                "Профиль изменён. Копия прежнего хранилища сохранена, но не удалось "
                "обновить журнал или создать новую копию. Проверьте свободное место."
            )

    def read(self, kind, i, blob):
        """Проверяет тег поля и декодирует его JSON."""
        return json.loads(self.cipher.open(blob, enc([1, kind, i])))

    def seal(self, kind, i, data):
        """Шифрует данные с привязкой к ассоциированным данным."""
        return self.cipher.seal(enc(data), enc([1, kind, i]))

    def password(self, i):
        """Расшифровывает один пароль по явному запросу."""
        return self.read(
            "secret",
            i,
            self.db.execute("SELECT secret FROM entries WHERE id=?", (i,)).fetchone()[0],
        )

    def history(self, i):
        """Возвращает до пяти прежних паролей от нового к старому."""
        return [
            self.read("past", i + token, data)
            for token, data in self.db.execute(
                "SELECT token,secret FROM history WHERE eid=? ORDER BY rowid DESC", (i,)
            )
        ]

    def _save(self, record, i, groups):
        """Обновляет данные внутри транзакции вызывающего метода."""
        check(record)
        data = record.copy()
        pwd = data.pop("password")
        now = int(time.time())
        changed = now
        if i:
            old = self.password(i)
            changed = self.items[i]["changed"]
            if old != pwd:
                token = secrets.token_hex(16)
                self.db.execute(
                    "INSERT INTO history VALUES(?,?,?)",
                    (i, token, self.seal("past", i + token, [changed, old])),
                )
                self.db.execute(
                    "DELETE FROM history WHERE eid=? AND rowid NOT IN (SELECT rowid FROM history WHERE eid=? ORDER BY rowid DESC LIMIT 5)",
                    (i, i),
                )
                changed = now
        else:
            i = secrets.token_hex(16)
        s = self.analyzer.score(pwd, data["title"], data["login"], False)
        data.update(
            created=self.items.get(i, {}).get("created", now),
            changed=changed,
            level=s.level,
        )
        name = data.pop("group")
        if name not in groups:
            gid = secrets.token_hex(16)
            self.db.execute(
                "INSERT INTO groups VALUES(?,?)", (gid, self.seal("group", gid, name))
            )
            groups[name] = gid
        self.db.execute(
            """INSERT INTO entries VALUES (?,?,?,?) ON CONFLICT(id) DO UPDATE SET
            metadata=excluded.metadata,secret=excluded.secret,gid=excluded.gid""",
            (
                i,
                self.seal("meta", [i, groups[name]], data),
                self.seal("secret", i, pwd),
                groups[name],
            ),
        )
        return i, {**data, "group": name}

    def save(self, record, i=None):
        """Фиксирует запись, обновляет индекс и сохраняет резервную копию."""
        groups = {v: k for k, v in self.groups.items()}
        with self.db:
            key, data = self._save(record, i, groups)
        self.items[key] = data
        self.groups = {v: k for k, v in groups.items()}
        self.log("Изменение записи" if i else "Добавление записи", key)
        self.snapshot()
        return key

    def delete(self, i):
        """Удаляет запись вместе с привязанной историей."""
        with self.db:
            self.db.execute("DELETE FROM entries WHERE id=?", (i,))
        del self.items[i]
        self.log("Удаление записи", i)
        self.snapshot()

    def import_csv(self, path):
        """Добавляет все строки валидного CSV одной транзакцией."""
        groups = {v: k for k, v in self.groups.items()}
        records = parse_csv(path)
        with self.db:
            added = dict(self._save(r, None, groups) for r in records)
        self.groups = {v: k for k, v in groups.items()}
        self.items.update(added)
        self.log("Импорт CSV")
        self.snapshot()
        return len(added)

    def export_csv(self, path, pw, confirmed):
        """Записывает открытые поля после подтверждения и повторного входа."""
        if confirmed is not True:
            raise Problem("Подтвердите экспорт.")
        self.verify(pw)
        stream = io.StringIO(newline="")
        w = csv.writer(stream, quoting=csv.QUOTE_ALL)
        w.writerow(FIELDS)
        for i, row in self.items.items():
            w.writerow([self.password(i) if k == "password" else row[k] for k in FIELDS])
        atomic(path, stream.getvalue().encode("utf-8-sig"))
        self.log("Экспорт открытого CSV")

    def search(self, text="", group=None, level=None):
        """Фильтрует индекс без обращения к полям секретов."""
        query = text.strip().casefold()
        return [
            i
            for i, r in self.items.items()
            if (level is None or level == r["level"])
            and (group is None or r["group"] == group)
            and any(
                query in r[k].casefold() for k in ("title", "login", "url", "tags", "group")
            )
        ]

    def audit(self):
        """Находит слабые, повторяющиеся, устаревшие и потенциально утёкшие пароли."""
        salt = secrets.token_bytes(32)
        hashes = {}
        flags = {}
        for i, r in self.items.items():
            p = self.password(i)
            hashes[i] = hmac.digest(salt, p.encode(), "sha256")
            score = self.analyzer.score(p, r["title"], r["login"], False)
            flags[i] = [
                msg
                for ok, msg in [
                    (score.level < 3, "Слабый"),
                    (score.breach, "Возможная утечка"),
                    (time.time() - r["changed"] > self.cfg["age"] * 86400, "Устарел"),
                ]
                if ok
            ]
        counts = Counter(hashes.values())
        for i, h in hashes.items():
            if counts[h] > 1:
                flags[i].append("Повтор")
        self.log("Аудит хранилища")
        return {i: v for i, v in flags.items() if v}

    def html(self, path, report):
        # Идентификаторы вместо пользовательских строк исключают утечку из названий.
        """Записывает обезличенный отчёт без названий и значений полей."""
        body = "".join(
            f"<tr><td>{html.escape(i[:12])}</td><td>{html.escape(', '.join(v))}</td></tr>"
            for i, v in report.items()
        )
        text = f"""<!doctype html><html lang="ru"><meta charset="utf-8"><title>Аудит PassGuard</title>
        <style>body{{font:16px sans-serif;margin:6%;color:#16334b}}td,th{{text-align:left;padding:12px;border-bottom:1px solid #ddd}}</style>
        <h1>PassGuard · Аудит</h1><p>{stamp(time.time())} · Проверено {len(self.items)} · Требуют внимания {len(report)}</p>
        <p>Порог давности — {self.cfg["age"]} дн. {"Ограниченный режим." if self.analyzer.bad else ""}</p>
        <table><tr><th>Код записи</th><th>Замечания</th></tr>{body}</table></html>"""
        atomic(path, text.encode())
        self.log("Экспорт аудита")

    def backup(self, path):
        """Получает согласованную копию SQLite через API резервирования."""
        if path.exists():
            raise Problem("Укажите новое имя файла.")
        dest = sqlite3.connect(path)
        try:
            self.db.backup(dest)
            dest.execute("PRAGMA journal_mode=DELETE")
        finally:
            dest.close()
        if path.parent != self.backups:
            self.log("Резервная копия")

    def snapshot(self):
        """Обновляет ротацию пяти автоматических копий."""
        tmp = self.backups / (secrets.token_hex(12) + ".tmp")
        try:
            self.backup(tmp)
            tmp.rename(self.backups / f"auto-{time.time_ns()}.pgvault")
            for old in sorted(self.backups.glob("auto-*.pgvault"))[:-5]:
                old.unlink()
        except (OSError, sqlite3.Error) as e:
            self.log("Автоматическая копия", ok=False)
            raise Problem("Изменения сохранены. Не удалось сделать резервную копию.") from e
        finally:
            tmp.unlink(missing_ok=True)

    def restore(self, path, pw):
        """Проверяем все поля и переносим только данные в новую доверенную схему."""
        if self.db or path.stat().st_size > LIMIT or path.resolve() == self.path.resolve():
            raise Problem("Выберите отдельную копию до 50 МБ.")
        src = connection(path, True)
        tmp = self.home / (secrets.token_hex(12) + ".tmp")
        db = sqlite3.connect(tmp)
        db.execute("PRAGMA foreign_keys=ON")
        try:
            if src.execute("PRAGMA quick_check").fetchone() != ("ok",):
                raise Problem("Копия повреждена.")
            if (
                src.execute(
                    "SELECT count(*) FROM sqlite_schema WHERE type IN ('trigger','view','table')"
                ).fetchone()[0]
                != 4
            ):
                raise Problem("Неизвестный формат копии.")
            db.executescript(SCHEMA)
            with db:
                db.executemany(
                    "INSERT INTO vault VALUES(?,?,?,?,?,?)",
                    src.execute("SELECT * FROM vault"),
                )
                db.executemany(
                    "INSERT INTO groups VALUES(?,?)",
                    src.execute("SELECT * FROM groups"),
                )
                db.executemany(
                    "INSERT INTO entries VALUES(?,?,?,?)",
                    src.execute("SELECT * FROM entries"),
                )
                db.executemany(
                    "INSERT INTO history VALUES(?,?,?)",
                    src.execute("SELECT * FROM history ORDER BY rowid"),
                )
            self.attach(db, self.unwrap(db, pw))
            for i, r in self.items.items():
                check(
                    {
                        **{k: r[k] for k in FIELDS if k != "password"},
                        "password": self.password(i),
                    }
                )
                self.history(i)
            self.lock("Проверка резервной копии")
            if self.path.exists():
                # Сохраняем старое состояние вместе с возможным WAL.
                saved = self.backups / f"before-{time.time_ns()}.pgvault"
                for suffix in ("", "-wal", "-shm"):
                    origin = Path(str(self.path) + suffix)
                    if origin.exists():
                        atomic(Path(str(saved) + suffix), origin.read_bytes())
                for suffix in ("-wal", "-shm"):
                    Path(str(self.path) + suffix).unlink(missing_ok=True)
            os.replace(tmp, self.path)
            self.log("Восстановление")
        finally:
            if self.cipher:
                self.lock()
            src.close()
            db.close()
            tmp.unlink(missing_ok=True)
