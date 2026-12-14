"""Два профиля шифрования. Формат поля — nonce || ciphertext || tag."""

import ctypes as ct
import hashlib
import hmac
import json
import os
import secrets
import struct
import time

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from gostcrypto.gostcipher.gost_34_12_2015 import GOST34122015Kuznechik

from .analysis import DATA

GOST = "gost"
AES = "aes"
LIB = DATA / ("pgcore.dll" if os.name == "nt" else "pgcore.so")


def native():
    """Проверка бинарного файла перед загрузкой."""
    fp = json.loads((DATA / "manifest.json").read_text("utf8"))
    if hashlib.sha256(LIB.read_bytes()).hexdigest() != fp["bootstrap"]:
        raise RuntimeError("Нарушена целостность криптомодуля.")
    dll = ct.CDLL(str(LIB))
    ptr = ct.c_void_p
    dll.streebog.argtypes = [ptr, ct.c_size_t, ct.c_int, ptr]
    dll.derive.argtypes = [ptr, ct.c_size_t, ptr, ct.c_int, ptr]
    dll.kuz.argtypes = [ptr, ptr, ptr]
    dll.kuz.restype = dll.derive.restype = dll.streebog.restype = None
    return dll


def wipe(buf):
    """Перезаписывает содержимое изменяемого буфера нулями."""
    buf[:] = b"\0" * len(buf)


def streebog(data, bits=256):
    """Вычисляет Стрибог-256 или Стрибог-512."""
    if bits not in (256, 512) or not isinstance(data, bytes):
        raise ValueError()
    out = ct.create_string_buffer(bits // 8)
    CORE.streebog(data, len(data), bits, out)
    return out.raw


def derive(password, salt, profile, rounds):
    """Получает 256-битный KEK с проверкой допустимых параметров."""
    if (
        not isinstance(password, str)
        or not 1 <= len(password) <= 256
        or type(salt) is not bytes
        or len(salt) != 16
        or type(rounds) is not int
    ):
        raise ValueError("Некорректные данные для получения ключа.")
    pw = password.encode()
    if profile == AES and 3 <= rounds <= 30:
        return bytearray(hash_secret_raw(pw, salt, rounds, 65536, 2, 32, Type.ID))
    if profile == GOST and 1 <= rounds <= 500000:
        result = bytearray(32)
        CORE.derive(pw, len(pw), salt, rounds, (ct.c_ubyte * 32).from_buffer(result))
        return result
    raise ValueError("Неизвестный профиль или параметры ключа.")


def calibrate(profile):
    """Цель — около 0,95 с на данном компьютере."""
    start = 30000 if profile == GOST else 3
    before = time.perf_counter()
    wipe(derive(secrets.token_hex(16), secrets.token_bytes(16), profile, start))
    target = int(start * 0.95 / max(0.001, time.perf_counter() - before))
    return max(10000, min(500000, target)) if profile == GOST else max(3, min(30, target))


def gf(a, b):
    """Умножение в поле GF(2^128), полином x^128 + x^7 + x^2 + x + 1."""
    r = 0
    while b:
        if b & 1:
            r ^= a
        a <<= 1
        if a >> 128:
            a ^= (1 << 128) | 135
        b >>= 1
    return r


def block(x):
    return x.to_bytes(16, "big")


def num(b):
    return int.from_bytes(b, "big")


class Cipher:
    """Шифрование и аутентификация с ключом выбранного профиля."""

    def __init__(self, key, profile):
        if len(key) != 32 or profile not in (AES, GOST):
            raise ValueError()
        self.profile = profile
        self.key = bytearray(key)
        self.schedule = bytearray()
        if profile == GOST:
            obj = GOST34122015Kuznechik(bytearray(key))
            self.schedule = bytearray().join(obj._cipher_iter_key)
            obj.clear()

    def clear(self):
        wipe(self.key)
        wipe(self.schedule)
        self.profile = None

    def e(self, b):
        if len(b) != 16 or self.profile != GOST or len(self.schedule) != 160:
            raise ValueError()
        out = ct.create_string_buffer(16)
        CORE.kuz((ct.c_ubyte * 160).from_buffer(self.schedule), b, out)
        return out.raw

    def stream(self, iv, p):
        """Применяет гамму MGM со счётчиком в правой половине блока."""
        y = num(self.e(iv))
        result = bytearray()
        for i in range(0, len(p), 16):
            result.extend(a ^ b for a, b in zip(p[i : i + 16], self.e(block(y))))
            y = (y & ~((1 << 64) - 1)) | ((y + 1) & ((1 << 64) - 1))
        return bytes(result)

    def tag(self, iv, c, aad):
        """Вычисляет полную 128-битную имитовставку MGM."""
        z = num(self.e(block(num(iv) | (1 << 127))))
        acc = 0
        for seq in (aad, c, struct.pack(">QQ", 8 * len(aad), 8 * len(c))):
            for i in range(0, len(seq), 16):
                acc ^= gf(num(self.e(block(z))), num(seq[i : i + 16].ljust(16, b"\0")))
                z = (z + (1 << 64)) % (1 << 128)
        return self.e(block(acc))

    def seal(self, data, aad):
        """Шифрует данные с привязкой к ассоциированным данным."""
        if self.profile == AES:
            iv = secrets.token_bytes(12)
            return iv + AESGCM(self.key).encrypt(iv, data, aad)
        iv = block(secrets.randbits(127))
        c = self.stream(iv, data)
        return iv + c + self.tag(iv, c, aad)

    def open(self, blob, aad):
        """Проверяет аутентичность до возврата открытого текста."""
        if not isinstance(blob, bytes) or len(blob) < 28:
            raise InvalidTag()
        if self.profile == AES:
            return AESGCM(self.key).decrypt(blob[:12], blob[12:], aad)
        iv, c = blob[:16], blob[16:-16]
        if (
            len(blob) < 32
            or iv[0] & 128
            or not hmac.compare_digest(self.tag(iv, c, aad), blob[-16:])
        ):
            raise InvalidTag()
        return self.stream(iv, c)


CORE = native()
