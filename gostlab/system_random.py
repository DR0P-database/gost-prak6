"""Генерация чисел из системных измерений в бинарном формате и ГОСТ Р 34.11-94."""
import os
import platform
import struct
import time
from dataclasses import dataclass
from threading import Lock
from .gost_hash import BLOCK_SIZE, DIGEST_BITS, gost3411_94


def _plural_ru(count: int, form1: str, form2: str, form5: str) -> str:
    """Выбрать правильное склонение слова в русском языке для числа count."""
    mod100 = abs(count) % 100
    if 11 <= mod100 <= 19:
        return form5
    mod10 = mod100 % 10
    if mod10 == 1:
        return form1
    if 2 <= mod10 <= 4:
        return form2
    return form5


@dataclass(frozen=True)
class SystemProfile:
    """Характеристики разрядности системы, определяемые перед выбором сложности p и q."""
    cpu_bits: int
    architecture: str
    word_bytes: int
    hash_block_bits: int = DIGEST_BITS

    def blocks_for(self, bit_count: int) -> int:
        """Сколько 256-битных блоков ГОСТ Р 34.11-94 нужно для числа заданной битности."""
        if bit_count <= 0:
            return 0
        return (bit_count + self.hash_block_bits - 1) // self.hash_block_bits

    def words_for(self, bit_count: int) -> int:
        """Сколько машинных слов процессора занимает число заданной битности."""
        if bit_count <= 0:
            return 0
        return (bit_count + self.cpu_bits - 1) // self.cpu_bits

    def _format_size_line(self, name: str, bit_count: int) -> str:
        byte_count = (bit_count + 7) // 8 if bit_count > 0 else 0
        words = self.words_for(bit_count)
        blocks = self.blocks_for(bit_count)
        bytes_word = _plural_ru(byte_count, 'байт', 'байта', 'байт')
        words_word = _plural_ru(words, 'машинное слово', 'машинных слова', 'машинных слов')
        blocks_word = _plural_ru(blocks, 'блок', 'блока', 'блоков')
        return (
            f'Для {name}={bit_count} бит ({byte_count} {bytes_word}): '
            f'{words} {words_word} по {self.cpu_bits} бит, '
            f'{blocks} {blocks_word} ГОСТ-хеша'
        )

    def summary_lines(self, p_bits: int, q_bits: int) -> list[str]:
        """Краткая диагностика системы для показа перед выбором сложности генерации."""
        word_bytes_label = _plural_ru(self.word_bytes, 'байт', 'байта', 'байт')
        block_bytes_label = _plural_ru(BLOCK_SIZE, 'байт', 'байта', 'байт')
        return [
            f'Процессор: {self.cpu_bits} бит ({self.architecture}), '
            f'1 машинное слово (регистр) = {self.cpu_bits} бит ({self.word_bytes} {word_bytes_label})',
            f'Формат системных измерений: бинарный ({self.cpu_bits}-битные целые числа, без ASCII)',
            f'Блок генератора (ГОСТ Р 34.11-94): {self.hash_block_bits} бит ({BLOCK_SIZE} {block_bytes_label})',
            self._format_size_line('p', p_bits),
            self._format_size_line('q', q_bits),
        ]


def detect_system_profile() -> SystemProfile:
    """Определить разрядность и архитектуру процессора перед выбором сложности."""
    word_bytes = struct.calcsize('P')
    cpu_bits = word_bytes * 8
    architecture = platform.machine() or platform.architecture()[0]
    return SystemProfile(
        cpu_bits=cpu_bits,
        architecture=architecture,
        word_bytes=word_bytes,
    )


_PROFILE = detect_system_profile()
_WORD_FMT = '<Q' if _PROFILE.cpu_bits >= 64 else '<I'
_WORD_MASK = (1 << (64 if _PROFILE.cpu_bits >= 64 else 32)) - 1

_counter = 0
_state = bytes(BLOCK_SIZE)
_lock = Lock()


def _pack_measurements(values: list[int]) -> bytes:
    """Упаковать системные измерения в бинарный формат по разрядности процессора."""
    return b''.join(struct.pack(_WORD_FMT, value & _WORD_MASK) for value in values)


def _next_block() -> bytes:
    """Собрать системные измерения в бинарном формате и получить 32 байта через ГОСТ Р 34.11-94."""
    global _counter, _state

    with _lock:
        _counter += 1
        measurements = [os.getpid(), time.time_ns(), time.process_time_ns(), _counter]

        # Интервалы зависят в том числе от планирования процесса системой.
        previous = time.perf_counter_ns()
        for _ in range(16):
            current = time.perf_counter_ns()
            measurements.append(current - previous)
            previous = current

        data = _pack_measurements(measurements)
        _state = gost3411_94(_state + data)
        return _state


def randbits(bit_count: int) -> int:
    """Вернуть число от 0 до 2**bit_count−1. Старший бит может быть нулевым."""
    if bit_count < 0:
        raise ValueError('Количество битов должно быть неотрицательным')
    if bit_count == 0:
        return 0

    # Несколько блоков ГОСТ-хеша позволяют получить число длиннее 256 бит.
    data = bytearray()
    while len(data) * 8 < bit_count:
        data.extend(_next_block())

    value = int.from_bytes(data, 'big')
    mask = (1 << bit_count) - 1
    return value & mask


def randbelow(limit: int) -> int:
    """Вернуть число от 0 до limit−1, отбрасывая выходящие за диапазон."""
    if limit <= 0:
        raise ValueError('Верхняя граница должна быть положительной')
    if limit == 1:
        return 0

    bit_count = (limit - 1).bit_length()
    while True:
        value = randbits(bit_count)
        # Отбрасывание сохраняет равномерность при равномерных исходных битах.
        if value < limit:
            return value
