"""Сборка локального фильтра для проверки без передачи запросов в сеть."""

import json
import re
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import numpy as np


def load(i):
    prefix = f"{i:02X}"
    for attempt in range(5):
        host = (
            "https://raw.githubusercontent.com/united-nodes/hibp-tiny/main/",
            "https://cdn.jsdelivr.net/gh/united-nodes/hibp-tiny@main/",
        )[attempt % 2]
        try:
            with urllib.request.urlopen(host + "data/" + prefix + ".txt", timeout=30) as f:
                rows = f.read(5000000).splitlines()
            if not 20000 < len(rows) < 90000 or not all(
                re.fullmatch(rb"[A-Fa-f0-9]{38}", r) for r in rows
            ):
                raise ValueError(f"Структура файла {prefix}, строк {len(rows)}")
            return b"".join(
                bytes.fromhex(prefix + r.decode("ascii")) for r in sorted(set(rows))
            )
        except Exception as e:
            if attempt == 4:
                raise
            print(prefix, type(e).__name__, flush=True)
            time.sleep(2)


if __name__ == "__main__":
    table = np.zeros(32 * 1024 * 1024, dtype=np.uint8)
    total = 0
    with ThreadPoolExecutor(5) as pool:
        for i, chunk in enumerate(pool.map(load, range(256))):
            a, b = (
                np.frombuffer(chunk, dtype="<u8,u8,u4")["f0"],
                np.frombuffer(chunk, dtype="<u8,u8,u4")["f1"],
            )
            total += len(a)
            for k in range(12):
                positions = (a + k * (b | 1)) & (8 * len(table) - 1)
                np.bitwise_or.at(
                    table, positions >> 3, (1 << (positions & 7)).astype(np.uint8)
                )
            if i % 16 == 0:
                print(i, total, flush=True)
    Path("assets/bloom.bin").write_bytes(table.tobytes())
    Path("assets/bloom.json").write_text(
        json.dumps(dict(source="united-nodes/hibp-tiny", n=total, m=table.size * 8, k=12))
    )
    print(total)
