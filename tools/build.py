"""Сборка каталога Windows PyInstaller с отдельным манифестом."""

import os
import shutil
import ssl
import subprocess
import sys
from importlib.metadata import distribution
from pathlib import Path
from unittest.mock import patch


def run(*args):
    subprocess.run([sys.executable, "-m", *args], check=True)


def install_tls_data(dest):
    """Include the SSL policy file required by the bundled Python, if present."""
    internal = dest / "_internal"
    policy = Path(ssl.__file__).with_name("codex-rejected-cas.pem")
    if policy.is_file():
        shutil.copyfile(policy, internal / policy.name)
    # In a frozen app ssl.py resolves sibling data relative to _internal.
    # Check that path without opening a socket or using a password.
    with patch.object(ssl, "__file__", str(internal / "ssl.py")):
        ssl.create_default_context()


def build(output=Path("dist")):
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication

    from pg.style import icon

    app = QApplication([])
    Path("build").mkdir(exist_ok=True)
    icon("brand", side=128).pixmap(128, 128).save("build/icon.ico")
    run("tools.manifest")
    flags = []
    for f in Path("assets").iterdir():
        if f.suffix not in (".lib", ".exp", ".so"):
            flags += ["--add-data", str(f) + ":assets"]
    run(
        "PyInstaller",
        "--distpath",
        str(output),
        "--noconfirm",
        "--windowed",
        "--onedir",
        "--noupx",
        "--name",
        "PassGuard",
        "--icon",
        "build/icon.ico",
        "--log-level",
        "WARN",
        "--exclude-module",
        "scipy",
        "--exclude-module",
        "sklearn",
        "--exclude-module",
        "onnx",
        "--exclude-module",
        "matplotlib",
        "--exclude-module",
        "pytest",
        "--exclude-module",
        "pandas",
        "--exclude-module",
        "tkinter",
        "--exclude-module",
        "IPython",
        *flags,
        "main.py",
    )
    dest = output / "PassGuard"
    install_tls_data(dest)
    run("tools.manifest", str(dest))
    folder = dest / "licenses"
    folder.mkdir(exist_ok=True)
    for pkg in [
        "PySide6-Essentials",
        "shiboken6",
        "cryptography",
        "argon2-cffi",
        "argon2-cffi-bindings",
        "cffi",
        "gostcrypto",
        "numpy",
        "onnxruntime",
        "packaging",
        "flatbuffers",
        "protobuf",
        "wordfreq",
        "PyInstaller",
        "zxcvbn",
    ]:
        dist = distribution(pkg)
        for f in dist.files:
            if (
                "license" in f.name.lower()
                or "copying" in f.name.lower()
                or "thirdpartynotices" in f.name.lower()
            ):
                if f.suffix.lower() not in (".py", ".pyc", ".pyd", ".dll"):
                    shutil.copyfile(dist.locate_file(f), folder / (pkg + "-" + f.name))
    shutil.copyfile(Path(sys.base_prefix) / "LICENSE.txt", folder / "python.txt")
    if Path("NOTICE.md").exists():
        shutil.copy("NOTICE.md", dest)
    if Path("START.txt").exists():
        shutil.copy("START.txt", dest)
    for f in Path("licenses").glob("*"):
        shutil.copyfile(f, folder / f.name)
    app.quit()


if __name__ == "__main__":
    build()
