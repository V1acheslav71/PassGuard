"""Локальные измерения. Удаляемое тестовое хранилище, без пользовательских данных."""

import json
import tempfile
import time
from pathlib import Path

from pg.analysis import DATA, Analyzer, features, generate, hit
from pg.crypto import AES, GOST, Cipher, calibrate, derive
from pg.vault import FIELDS, Vault, connection


def ms(fn, count=1):
    start = time.perf_counter()
    for _ in range(count):
        fn()
    return (time.perf_counter() - start) * 1000 / count


def bench():
    a = Analyzer()
    p = generate()[0]
    x = features(p)
    result = {
        "generate_ms": ms(generate, 1000),
        "score_ms": ms(lambda: a.score(p), 500),
        "model_ms": ms(lambda: a.classify(x, True), 500),
    }
    bloom = json.loads((DATA / "bloom.json").read_bytes())
    import math

    n, m, k = map(bloom.get, ("n", "m", "k"))
    result["theory_fpr"] = (1 - math.exp(-k * n / m)) ** k
    result["positive_per_100k_synthetic"] = sum(
        hit(a.bloom, f"PassGuard/test/2026/long-unique/{j:09d}") for j in range(100000)
    )
    for profile in (GOST, AES):
        rounds = calibrate(profile)
        result[profile] = {
            "rounds": rounds,
            "key_ms": ms(lambda: derive(p, bytes(16), profile, rounds), 2),
        }
        with tempfile.TemporaryDirectory(dir=".") as home:
            v = Vault(Path(home), a)
            v.create(p, profile)
            key = bytes(v.cipher.key)
            groups = {}

            def batch(start, end):
                with v.db:
                    for j in range(start, end):
                        v._save(
                            dict.fromkeys(FIELDS, "")
                            | {
                                "title": f"Учебная запись {j}",
                                "login": "user@example.org",
                                "password": generate()[0],
                            },
                            None,
                            groups,
                        )
                v.lock()

            batch(0, 1000)

            def read():
                v.attach(connection(v.path), Cipher(key, profile))

            result[profile]["open_1000_ms"] = ms(read)
            assert len(v.items) == 1000
            batch(1000, 10000)
            result[profile]["open_10000_ms"] = ms(read)
            assert len(v.items) == 10000
            result[profile]["records"] = len(v.items)
            v.lock()
    Path("reports/bench.json").write_text(json.dumps(result, indent=2))
    print(result)


if __name__ == "__main__":
    bench()
