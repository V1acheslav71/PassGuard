"""Локальная оценка, независимые признаки модели, генерация и k-анонимность."""

import collections
import hashlib
import http.client
import json
import math
import re
import secrets
import ssl
import string
import struct
from dataclasses import dataclass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DATA = ROOT / "assets"
LEVELS = ["Очень слабый", "Слабый", "Средний", "Стойкий", "Очень стойкий"]
RU = "абвгдеёжзийклмнопрстуфхцчшщъыьэюя"
SETS = [
    string.ascii_lowercase,
    string.ascii_uppercase,
    RU,
    RU.upper(),
    string.digits,
    string.punctuation,
]
ROWS = (
    "qwertyuiop",
    "asdfghjkl",
    "zxcvbnm",
    "йцукенгшщзхъ",
    "фывапролджэ",
    "ячсмитьбю",
    "1234567890",
)
LEET = str.maketrans("@043157$!", "aoeisttsi")
WORDS = (
    "password",
    "qwerty",
    "admin",
    "passwor",
    "hello",
    "love",
    "secret",
    "dragon",
    "welcome",
    "monkey",
    "master",
    "ilove",
    "пароль",
    "привет",
    "любовь",
    "йцукен",
    "секрет",
    "letmein",
    "football",
    "login",
    "shadow",
    "summer",
    "winter",
    "passguard",
)
NAMES = [
    "Длина",
    "Строчные",
    "Прописные",
    "Цифры",
    "Спецсимволы",
    "Разные символы",
    "Доля уникальных",
    "Частота символа",
    "Энтропия Шеннона",
    "Смены класса",
    "Серия повторов",
    "Последовательность",
    "Классы символов",
    "Размер алфавита",
    "Оценка энтропии",
    "Доля слов",
    "Старт с буквы",
    "Цифра в конце",
    "Кириллица",
    "Смежные повторы",
    "Доля цифр",
    "Доля букв",
    "Повтор подстроки",
    "Год",
    "Пробелы",
    "Длина серии букв",
]


def generate(n=20, groups=(0, 1, 4, 5), exclude=True):
    """Выбор с обязательным включением каждого заданного класса."""
    if (
        type(n) is not int
        or not 8 <= n <= 128
        or not groups
        or any(type(i) is not int or not 0 <= i < 6 for i in groups)
    ):
        raise ValueError("Выберите хотя бы один набор символов.")
    pool = [SETS[i] for i in sorted(set(groups))]
    if exclude:
        pool = [s.translate(str.maketrans("", "", "0O1lIОоo")) for s in pool]
    chars = "".join(pool)
    # Генерация с обязательным символом каждого класса и перемешиванием Фишера — Йетса.
    arr = [secrets.choice(s) for s in pool] + [
        secrets.choice(chars) for _ in range(n - len(pool))
    ]
    for i in range(n - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        arr[i], arr[j] = arr[j], arr[i]
    return "".join(arr), n * math.log2(len(chars))


def phrase(words, n, sep):
    """Выбирает независимые слова с возвращением из проверенного словаря."""
    if (
        type(n) is not int
        or not 4 <= n <= 12
        or len(words) < 7776
        or not isinstance(sep, str)
        or len(sep) > 4
        or any(not c.isprintable() for c in sep)
    ):
        raise ValueError("Проверьте словарь, разделитель и количество слов.")
    return sep.join(secrets.choice(words) for _ in range(n)), n * math.log2(len(words))


def features(p):
    """26 чисел. Вход модели не включает результат запроса к фильтру."""
    if not isinstance(p, str) or not 1 <= len(p) <= 256:
        raise ValueError("Введите от 1 до 256 символов.")
    n = len(p)
    low = p.lower()
    counts = collections.Counter(p)
    classes = [0 if c.islower() else 1 if c.isupper() else 2 if c.isdigit() else 3 for c in p]
    a, b, c, d = [classes.count(i) for i in range(4)]
    size = sum(len(s) for s in SETS if any(x in s for x in p)) or len(counts)
    run = seq = best = longest = 1
    prev = None
    for x, y in zip(low, low[1:]):
        step = ord(y) - ord(x)
        run = run + 1 if x == y else 1
        seq = (seq + 1 if step == prev else 2) if 0 < abs(step) <= 3 else 1
        longest = max(longest, seq)
        best = max(run, best)
        prev = step
    entropy = -sum(v / n * math.log2(v / n) for v in counts.values())
    clean = low.translate(LEET)
    fraction = min(1, sum(len(w) for w in WORDS if w in clean) / n)
    return [
        n,
        a,
        b,
        c,
        d,
        len(counts),
        len(counts) / n,
        max(counts.values()),
        entropy,
        sum(x != y for x, y in zip(classes, classes[1:])),
        best,
        longest,
        len(set(classes)),
        size,
        n * math.log2(size),
        fraction,
        int(p[0].isalpha()),
        int(p[-1].isdigit()),
        sum(x in RU for x in low),
        sum(x == y for x, y in zip(p, p[1:])),
        c / n,
        (a + b) / n,
        int(bool(re.search(r"(.{2,32})\1", low))),
        int(bool(re.search(r"(?:19|20)\d{2}", p))),
        p.count(" "),
        max(map(len, re.findall(r"[^\W\d_]+", p)), default=0),
    ]


def digest(p):
    # SHA-1 используется исключительно как индекс публичного набора HIBP.
    return hashlib.sha1(p.encode(), usedforsecurity=False).digest()


def hit(table, p):
    """Проверяет двенадцать позиций фильтра Блума."""
    a, b = struct.unpack_from("<QQ", digest(p))
    mask = len(table) * 8 - 1
    for i in range(12):
        index = (a + i * (b | 1)) & mask
        if not table[index >> 3] & (1 << (index & 7)):
            return False
    return True


def online(p):
    """Один явный запрос. Нет перенаправлений, передаётся только префикс."""
    h = digest(p).hex().upper()
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    conn = http.client.HTTPSConnection("api.pwnedpasswords.com", timeout=5, context=context)
    try:
        conn.request(
            "GET",
            "/range/" + h[:5],
            headers={"Add-Padding": "true", "User-Agent": "PassGuard/1"},
        )
        response = conn.getresponse()
        if response.status != 200:
            raise OSError()
        lines = response.read(250001)
        if len(lines) > 250000 or not lines:
            raise OSError()
        matches = 0
        for line in lines.decode("ascii").splitlines():
            if not re.fullmatch(r"[a-fA-F0-9]{35}:\d+", line):
                raise OSError()
            if line[:35].upper() == h[5:]:
                matches = int(line[36:])
        return matches
    finally:
        conn.close()


@dataclass
class Score:
    """Результат проверки без сохранения исходной строки."""

    level: int
    dictionary: int
    ml: int | None
    probs: list
    factors: list
    warnings: list
    log10: float
    rank: int | None
    breach: bool
    bits: float


class Analyzer:
    """Загружает проверенные ресурсы и объединяет независимые оценки."""

    def __init__(self, bad=()):
        self.bad = set(bad)
        self.bloom = None if "bloom.bin" in bad else (DATA / "bloom.bin").read_bytes()
        self.ranks = {}
        if "ranks.bin" not in bad:
            rank = (DATA / "ranks.bin").read_bytes()
            self.ranks = {rank[i : i + 32]: i // 32 + 1 for i in range(0, len(rank), 32)}
        self.words = {
            lang: (DATA / (lang + ".txt")).read_text("utf8").splitlines()
            for lang in ("ru", "en")
            if lang + ".txt" not in bad
        }
        self.model = None
        if not self.bad.intersection({"model.onnx", "model.json"}):
            import onnxruntime as ort

            ort.disable_telemetry_events()
            opts = ort.SessionOptions()
            opts.intra_op_num_threads = 1
            self.model = ort.InferenceSession(
                (DATA / "model.onnx").read_bytes(),
                opts,
                providers=["CPUExecutionProvider"],
            )
            self.baseline = json.loads((DATA / "model.json").read_text("utf8"))["baseline"]

    def classify(self, x, explain):
        """Возвращает класс, вероятности и чувствительность к замене признаков."""
        if not self.model:
            return None, [], []
        import numpy as np

        batch = np.tile(np.array(x, dtype=np.float32), (1 + len(x) if explain else 1, 1))
        if explain:
            np.fill_diagonal(batch[1:], self.baseline)
        prob = self.model.run(None, {"features": batch})[1]
        y = int(prob[0].argmax())
        diff = prob[0, y] - prob[1:, y]
        factors = [NAMES[i] for i in np.argsort(-abs(diff))[:3] if abs(diff[i]) > 0.0001]
        return y, prob[0].tolist(), factors

    def score(self, p, title="", login="", explain=True, remote=False):
        """Ограничивает результат модели с учётом словаря, длины и фильтра."""
        x = features(p)
        low = p.casefold()
        raw = low.strip(string.punctuation + string.digits + " ")
        variants = list(
            dict.fromkeys(
                v
                for v in (p, low, raw, low.translate(LEET), raw.translate(LEET))
                if v and (v == p or len(v) >= 4)
            )
        )
        rank = next(
            (
                r
                for v in variants
                if (r := self.ranks.get(hashlib.sha256(v.encode()).digest()))
            ),
            None,
        )
        breach = remote or bool(self.bloom and hit(self.bloom, p))
        derived = bool(self.bloom and any(hit(self.bloom, v) for v in variants[1:]))
        warnings = []
        log = x[14] * math.log10(2)

        def warn(msg, cap):
            nonlocal log
            warnings.append(msg)
            log = min(log, cap)

        if breach:
            warn("Совпадение с базой утечек. Замените пароль.", 5)
        if rank:
            warn(
                f"Распространённый пароль или его основа, ранг {rank}.",
                math.log10(rank),
            )
        if derived:
            warn("Основа встречается в базе утечек.", 5)
        if len(p) < 12:
            warn(
                "Увеличьте длину до 12 символов.",
                3 if len(p) < 4 else 5 if len(p) < 8 else 9,
            )
        if x[15]:
            warn("Исключите предсказуемые слова.", 6.5)
        if any(
            row[j : j + 4] in low or row[j : j + 4][::-1] in low
            for row in ROWS
            for j in range(len(row) - 3)
        ):
            warn("Уберите клавиатурную последовательность.", 6)
        if x[10] >= 3 or x[22]:
            warn("Есть повторяющиеся фрагменты.", 6 if x[6] < 0.5 else 10)
        if x[11] >= 4:
            warn("Уберите последовательность символов.", 6)
        if x[23] or re.search(r"\d{1,2}[./-]\d{1,2}[./-]\d{2,4}", low):
            warn("Похоже на дату.", 8)
        if any(
            len(s.strip()) >= 3 and s.strip().casefold() in low
            for s in (title, login, login.partition("@")[0])
        ):
            warn("Пароль содержит название или логин.", 5)
        if x[12] == 1:
            log = min(log, x[8] * len(p) * math.log10(2))
        dictionary = sum(log >= t for t in (4, 7, 10, 14))
        ml, probs, factors = self.classify(x, explain)
        if probs and max(probs) < 0.6:
            warnings.append("Низкая уверенность модели.")
        if self.bad:
            warnings.append("Ограниченный режим. Проверка неполная.")
        level = min(
            dictionary,
            ml if ml is not None else 4,
            1 if breach or rank or len(p) < 8 else 4,
        )
        return Score(level, dictionary, ml, probs, factors, warnings, log, rank, breach, x[14])

    def master(self, p):
        """Проверяет политику при создании и замене мастер-пароля."""
        s = self.score(p)
        if not self.model or not self.bloom or not self.ranks:
            raise ValueError("Для назначения мастер-пароля восстановите компоненты анализа.")
        if (
            len(p) < 12
            or features(p)[12] < 4
            or features(p)[13] < 70
            or not any(c in string.punctuation for c in p)
            or s.level < 3
        ):
            raise ValueError(
                "Нужны 12–256 символов, оба регистра, цифра, знак и оценка «Стойкий» или выше."
            )
