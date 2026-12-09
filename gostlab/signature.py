"""ГОСТ Р 34.10-94 с хеш-функцией ГОСТ Р 34.11-94."""
from dataclasses import dataclass
from . import system_random
from .gost_hash import gost3411_94_hex
from .number_theory import check_both, inverse, quiet


@dataclass(frozen=True)
class PublicKey:
    p: int
    q: int
    a: int
    y: int


@dataclass(frozen=True)
class KeyPair:
    public: PublicKey
    x: int


@dataclass(frozen=True)
class Signature:
    r: int
    s: int


@dataclass(frozen=True)
class Packet:
    message: str
    digest: str
    signature: Signature


def hash_message(message, log=quiet):
    digest = gost3411_94_hex(message.encode('utf-8'))
    log('H(m) = ГОСТ Р 34.11-94(UTF-8(m)); длина хеша = 256 бит = 32 байта')
    log(f'H(m), hex (64 символа): {digest}')
    log(f'H(m), bin (256 бит): {int(digest, 16):0256b}')
    log(f'H(m), целое: {int(digest, 16)}')
    return digest


def hash_residue(digest, q, log=quiet):
    value = int(digest, 16) % q
    log(f'h = H(m) mod q = {value}')
    if value == 0:
        value = 1
        log('По правилу ГОСТ нулевой остаток хеша заменяем на 1')
    return value


def generate_keys(p_bits=512, q_bits=256, rounds=16, log=quiet, cancelled=lambda: False):
    if not (3 <= q_bits < p_bits and 4 <= p_bits <= 4096):
        raise ValueError('Нужно: 3 ≤ биты q < биты p ≤ 4096; биты p ≥ 4')
    if not 1 <= rounds <= 128:
        raise ValueError('Число раундов: от 1 до 128')

    profile = system_random.detect_system_profile()
    log('\nДИАГНОСТИКА СИСТЕМЫ ПЕРЕД ГЕНЕРАЦИЕЙ')
    for line in profile.summary_lines(p_bits, q_bits):
        log(line)

    def checkpoint():
        if cancelled():
            raise InterruptedError('Генерация отменена')

    attempt = 0
    while True:
        checkpoint()
        q = system_random.randbits(q_bits) | (1 << (q_bits - 1)) | 1
        attempt += 1
        log(f'\nКандидат q №{attempt} = {q}')
        if not check_both(q, rounds, log):
            continue
        # p=t*q+1. Для маленького диапазона перебираем t без повторений.
        low = ((1 << (p_bits - 1)) - 1 + q - 1) // q
        high = ((1 << p_bits) - 2) // q
        first_even = low + low % 2
        count = (high - first_even) // 2 + 1
        if count <= 0:
            log('Для этого q диапазон p пуст — выбираем другое q')
            continue
        candidates = list(range(count)) if count <= 256 else None
        found = False
        for index in range(count if candidates is not None else 4*p_bits):
            checkpoint()
            choice = candidates.pop(system_random.randbelow(len(candidates))) if candidates is not None else system_random.randbelow(count)
            t = first_even + 2*choice
            p = t*q+1
            log(f'\nКандидат p №{index+1}: t={t}; p=t*q+1={p}')
            log('t — вспомогательный чётный множитель, простота не требуется.')
            if check_both(p, rounds, log):
                found = True
                break
        if found:
            break
        log('Подходящее p не найдено — выбираем другое q')
    while True:
        checkpoint()
        g = system_random.randbelow(p - 3) + 2
        a = pow(g, t, p)
        log(f'g={g}; a=g^((p−1)/q) mod p={a}')
        if a != 1:
            break
    log(f'a^q mod p={pow(a, q, p)}; a≠1 ⇒ порядок a равен простому q')
    x = system_random.randbelow(q - 1) + 1
    y = pow(a, x, p)
    log(f'Секрет отправителя x={x}; простота x не требуется')
    log(f'Открытый ключ y=a^x mod p={y}')
    log(f'ПАРАМЕТРЫ: p={p} ({p.bit_length()} бит); q={q} ({q.bit_length()} бит)')
    return KeyPair(PublicKey(p, q, a, y), x)


def sign(message, keys, log=quiet, k=None):
    """Хеширование включено в подписание; готовый хеш извне не принимаем.

    Необязательный параметр k нужен только для демонстрации атак (повторный k).
    """
    public = keys.public
    digest = hash_message(message, log)
    h = hash_residue(digest, public.q, log)
    if k is not None:
        if not 0 < k < public.q:
            raise ValueError('Одноразовый ключ k должен удовлетворять 0 < k < q')
        candidates = (k,)
    else:
        candidates = (system_random.randbelow(public.q - 1) + 1 for _ in range(1024))

    for chosen_k in candidates:
        w = pow(public.a, chosen_k, public.p)
        r = w % public.q
        # Здесь нет ни деления, ни вычисления обратного элемента.
        s = (keys.x * r + chosen_k * h) % public.q
        log(f'Секретный одноразовый k={chosen_k}; простота k не требуется')
        log(f'w=a^k mod p={w}; r=w mod q={r}')
        log(f's=(x*r+k*h) mod q=({keys.x}*{r}+{chosen_k}*{h}) mod {public.q}={s}')
        if r and s:
            return Packet(message, digest, Signature(r, s))
        log('r=0 или s=0: выбираем новое k')
    raise ValueError('Не найдена ненулевая подпись. Для маленьких параметров создайте новые ключи.')


def verify(packet, public, log=quiet):
    """public — заранее доверенный ключ, не заменяется передаваемым пакетом."""
    r, s = packet.signature.r, packet.signature.s
    log(f'Получена подпись: r={r}, s={s}')
    log(f'Переданный H(m): {packet.digest}')
    digest = hash_message(packet.message, log)
    hash_matches = packet.digest == digest
    log(f'Переданный хеш совпал с вычисленным: {hash_matches}')
    if not (0 < r < public.q and 0 < s < public.q):
        log('ПОДПИСЬ НЕВЕРНА: нужно 0<r<q и 0<s<q')
        return False
    h = hash_residue(digest, public.q, log)
    v = inverse(h, public.q, log)
    z1 = s * v % public.q
    z2 = (public.q - r) * v % public.q
    left = pow(public.a, z1, public.p)
    right = pow(public.y, z2, public.p)
    u = (left * right % public.p) % public.q
    log(f'z1=s*v mod q={z1}; z2=(q−r)*v mod q={z2}')
    log(f'a^z1 mod p={left}; y^z2 mod p={right}')
    log(f'u=((a^z1*y^z2) mod p) mod q={u}; r={r}; u=r: {u == r}')
    valid = hash_matches and u == r
    log('ПОДПИСЬ ВЕРНА' if valid else 'ПОДПИСЬ НЕВЕРНА')
    return valid
