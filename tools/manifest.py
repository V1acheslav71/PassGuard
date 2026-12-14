"""Сборка эталонных сумм только из доверенной копии исходников."""

import hashlib
import json
import sys
from pathlib import Path

from pg.analysis import DATA, ROOT

lib = "pgcore.dll" if sys.platform == "win32" else "pgcore.so"


def write():
    (DATA / "manifest.json").write_text(json.dumps(info, indent=2))


info = {"bootstrap": hashlib.sha256((DATA / lib).read_bytes()).hexdigest()}
if len(sys.argv) == 1:
    write()
from pg.crypto import streebog  # noqa: E402

info["assets"] = {
    name: streebog((DATA / name).read_bytes()).hex()
    for name in (
        lib,
        "bloom.bin",
        "bloom.json",
        "ranks.bin",
        "ru.txt",
        "en.txt",
        "model.onnx",
        "model.json",
    )
}
info["sources"] = {
    p.relative_to(ROOT).as_posix(): streebog(p.read_bytes()).hex()
    for p in [*sorted((ROOT / "pg").glob("*.py")), *ROOT.glob("main.py")]
}
if len(sys.argv) > 1:
    dest = Path(sys.argv[1])
    info["executable"] = streebog((dest / "PassGuard.exe").read_bytes()).hex()
    (dest / "_internal/assets/manifest.json").write_text(json.dumps(info, indent=2))
else:
    write()
