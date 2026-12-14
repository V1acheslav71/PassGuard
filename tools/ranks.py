"""Однократная сборка стоп-листа для локальной проверки паролей."""

from hashlib import sha256
from pathlib import Path
from urllib.request import urlopen

url = "https://raw.githubusercontent.com/danielmiessler/SecLists/2024.1/Passwords/Common-Credentials/10-million-password-list-top-100000.txt"
with urlopen(url, timeout=30) as f:
    digests = dict.fromkeys(sha256(line.rstrip(b"\r\n")).digest() for line in f)
print(len(digests))
if len(digests) >= 100000:
    Path("assets/ranks.bin").write_bytes(b"".join(digests))
