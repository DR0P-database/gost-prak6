"""Хеш-функция ГОСТ Р 34.11-94 (256 бит) на базе библиотеки pygost.

Используется стандартный тестовый узел замены id-GostR3411-94-TestParamSet
(RFC 5831 / ГОСТ Р 34.11-94), проверяемый по официальным контрольным векторам.
"""
from pygost import gost341194

SBOX = 'id-GostR3411-94-TestParamSet'
BLOCK_SIZE = gost341194.BLOCKSIZE
DIGEST_BITS = gost341194.digest_size * 8


def gost3411_94(data: bytes) -> bytes:
    """Вычислить 256-битный хеш ГОСТ Р 34.11-94 (32 байта) через pygost."""
    return gost341194.new(bytes(data), sbox=SBOX).digest()


def gost3411_94_hex(data: bytes) -> str:
    """Вернуть 256-битный хеш ГОСТ Р 34.11-94 в hex-виде (64 символа) через pygost."""
    return gost341194.new(bytes(data), sbox=SBOX).hexdigest()
