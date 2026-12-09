"""Хеш-функция ГОСТ Р 34.11-94 (256 бит) на стандартной библиотеке Python.

Используется стандартный тестовый узел замены id-GostR3411-94-TestParamSet
(RFC 5831 / ГОСТ Р 34.11-94), проверяемый по официальным контрольным векторам.
"""
import struct

BLOCK_SIZE = 32
DIGEST_BITS = 256

# Узел замены id-GostR3411-94-TestParamSet (K1..K8, от младших 4 бит к старшим).
_SBOX = (
    (4, 10, 9, 2, 13, 8, 0, 14, 6, 11, 1, 12, 7, 15, 5, 3),
    (14, 11, 4, 12, 6, 13, 15, 10, 2, 3, 8, 1, 0, 7, 5, 9),
    (5, 8, 1, 13, 10, 3, 4, 2, 14, 15, 12, 7, 6, 0, 9, 11),
    (7, 13, 10, 1, 0, 8, 9, 15, 14, 4, 6, 12, 11, 2, 5, 3),
    (6, 12, 7, 1, 5, 15, 13, 8, 4, 10, 9, 14, 0, 3, 11, 2),
    (4, 11, 10, 0, 7, 2, 1, 13, 3, 6, 8, 5, 9, 12, 15, 14),
    (13, 11, 4, 1, 3, 15, 5, 9, 0, 10, 14, 7, 6, 8, 2, 12),
    (1, 15, 13, 0, 5, 7, 10, 4, 9, 2, 3, 14, 6, 11, 8, 12),
)

# Константа C3 ГОСТ Р 34.11-94 в порядке байтов от младшего к старшему.
_C3 = bytes.fromhex(
    'ff00ffff000000ffff0000ff00ffff0000ff00ff00ff00ffff00ff00ff00ff00'
)[::-1]
_ZERO_BLOCK = bytes(BLOCK_SIZE)
_CONSTANTS = (_ZERO_BLOCK, _C3, _ZERO_BLOCK)
_KEY_SCHEDULE = tuple(range(8)) * 3 + tuple(range(7, -1, -1))
_MASK32 = 0xFFFFFFFF
_MASK256 = (1 << 256) - 1


def _xor_bytes(left: bytes, right: bytes) -> bytes:
    return bytes(a ^ b for a, b in zip(left, right))


# Предвычисленные таблицы замены по байтам (пара 4-битных S-блоков за раз).
_SBOX_BYTE = tuple(
    tuple(
        (_SBOX[2 * i][b & 0xF] | (_SBOX[2 * i + 1][b >> 4] << 4)) << (8 * i)
        for b in range(256)
    )
    for i in range(4)
)


def _gost28147_encrypt(block: bytes, key: bytes) -> bytes:
    """Шифрование одного 64-битного блока по ГОСТ 28147-89 (32 раунда)."""
    n1, n2 = struct.unpack('<II', block)
    subkeys = struct.unpack('<8I', key)
    t0, t1, t2, t3 = _SBOX_BYTE
    for key_index in _KEY_SCHEDULE:
        s = (n1 + subkeys[key_index]) & _MASK32
        substituted = (
            t0[s & 0xFF]
            | t1[(s >> 8) & 0xFF]
            | t2[(s >> 16) & 0xFF]
            | t3[s >> 24]
        )
        rotated = ((substituted << 11) | (substituted >> 21)) & _MASK32
        n1, n2 = n2 ^ rotated, n1
    # После 32-го раунда финальная перестановка отменяется: возвращаем (n2, n1).
    return struct.pack('<II', n2, n1)


def _transform_a(block: bytes) -> bytes:
    """Линейное преобразование A(Y) над четырьмя 64-битными словами."""
    return block[8:] + _xor_bytes(block[:8], block[8:16])


def _transform_p(block: bytes) -> bytes:
    """Перестановка байтов P(Y) (транспонирование матрицы 4×8)."""
    return bytes(block[8 * i + m] for m in range(8) for i in range(4))


def _psi(block: bytes, times: int = 1) -> bytes:
    """Линейное перемешивающее преобразование psi, применённое times раз."""
    words = list(struct.unpack('<16H', block))
    for _ in range(times):
        top = words[0] ^ words[1] ^ words[2] ^ words[3] ^ words[12] ^ words[15]
        words = words[1:] + [top]
    return struct.pack('<16H', *words)


def _step(h: bytes, m: bytes) -> bytes:
    """Шаговая функция сжатия chi(H, M) ГОСТ Р 34.11-94."""
    u, v = h, m
    keys = [_transform_p(_xor_bytes(u, v))]
    for constant in _CONSTANTS:
        u = _xor_bytes(_transform_a(u), constant)
        v = _transform_a(_transform_a(v))
        keys.append(_transform_p(_xor_bytes(u, v)))

    encrypted = b''.join(
        _gost28147_encrypt(h[8 * i:8 * (i + 1)], keys[i]) for i in range(4)
    )
    mixed = _psi(_xor_bytes(m, _psi(encrypted, 12)), 1)
    return _psi(_xor_bytes(h, mixed), 61)


def gost3411_94(data: bytes) -> bytes:
    """Вычислить 256-битный хеш ГОСТ Р 34.11-94 (32 байта)."""
    h = _ZERO_BLOCK
    total_bits = 0
    control_sum = 0

    for offset in range(0, len(data), BLOCK_SIZE):
        chunk = data[offset:offset + BLOCK_SIZE]
        total_bits = (total_bits + len(chunk) * 8) & _MASK256
        if len(chunk) < BLOCK_SIZE:
            chunk = chunk + bytes(BLOCK_SIZE - len(chunk))
        control_sum = (control_sum + int.from_bytes(chunk, 'little')) & _MASK256
        h = _step(h, chunk)

    h = _step(h, total_bits.to_bytes(BLOCK_SIZE, 'little'))
    h = _step(h, control_sum.to_bytes(BLOCK_SIZE, 'little'))
    return h


def gost3411_94_hex(data: bytes) -> str:
    """Вернуть 256-битный хеш ГОСТ Р 34.11-94 в hex-виде (64 символа)."""
    return gost3411_94(data).hex()
