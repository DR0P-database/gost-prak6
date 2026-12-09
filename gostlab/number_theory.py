"""Арифметика, два вероятностных теста простоты и проверка чисел Кармайкла."""
from . import system_random
from math import gcd, isqrt


def quiet(message):
    pass


def inverse(value, modulus, log=quiet):
    """Расширенный Евклид. Нужен только при ПРОВЕРКЕ подписи."""
    old_r, r = modulus, value % modulus
    old_t, t = 0, 1
    log(f'Евклид: найти обратный к {value} по модулю {modulus}')
    while r:
        quotient = old_r // r
        log(f'{old_r} = {quotient} * {r} + {old_r % r}')
        old_r, r = r, old_r - quotient * r
        old_t, t = t, old_t - quotient * t
    if old_r != 1:
        raise ValueError('Обратного элемента нет')
    result = old_t % modulus
    log(f'Обратный элемент v={result}; {value}*{result} mod {modulus} = 1')
    return result


def _trivial(n, log):
    if n in (2, 3):
        log(f'{n}: простое (точный ответ)')
        return True
    if n < 2 or n % 2 == 0:
        log(f'{n}: не простое (меньше 2 или чётное)')
        return False
    return None


def _bases(n, rounds, bases):
    if rounds < 1:
        raise ValueError('Нужно хотя бы 1 испытание')
    if bases is None:
        # Ленивый генератор не тратит лишние вызовы ГСЧ для составных чисел.
        return (system_random.randbelow(n - 3) + 2 for _ in range(rounds)), rounds
    values = list(bases)
    if not values or any(not 2 <= a <= n - 2 for a in values):
        raise ValueError('Основания должны принадлежать [2, n−2]')
    return iter(values), len(values)


def miller_rabin(n, rounds=16, log=quiet, bases=None):
    log(f'\nМИЛЛЕР — РАБИН: n={n}, длина={n.bit_length()} бит')
    trivial = _trivial(n, log)
    if trivial is not None:
        return trivial
    d, power = n - 1, 0
    while d % 2 == 0:
        d //= 2
        power += 1
    log(f'n−1 = 2^{power} * {d}')
    chosen, total = _bases(n, rounds, bases)
    for index, a in enumerate(chosen, 1):
        common = gcd(a, n)
        log(f'Раунд {index}: a={a}; НОД(a,n)={common}')
        if common != 1:
            log('СОСТАВНОЕ: найден общий делитель')
            return False
        value = pow(a, d, n)
        log(f'x = {a}^{d} mod {n} = {value}')
        if value in (1, n - 1):
            log('Раунд пройден: x=1 или x=n−1')
            continue
        for j in range(1, power):
            value = value * value % n
            log(f'Квадрат {j}: x=x*x mod n = {value}')
            if value == n - 1:
                break
        else:
            log(f'СОСТАВНОЕ: свидетель a={a}')
            return False
        log('Раунд пройден: получено n−1')
    log(f'ВЕРОЯТНО ПРОСТОЕ: {total} раундов; '
        'при независимых случайных основаниях вероятность ошибки ≤ 4^(−t)')
    return True


def fermat(n, rounds=16, log=quiet, bases=None):
    """Тест Ферма: a^n mod n = a. Может пропускать числа Кармайкла."""
    log(f'\nФЕРМА: n={n}, длина={n.bit_length()} бит')
    trivial = _trivial(n, log)
    if trivial is not None:
        return trivial
    chosen, total = _bases(n, rounds, bases)
    for index, a in enumerate(chosen, 1):
        common = gcd(a, n)
        log(f'Раунд {index}: a={a}; НОД(a,n)={common}')
        if common != 1:
            log('СОСТАВНОЕ: найден общий делитель')
            return False
        value = pow(a, n, n)
        log(f'a^n mod n = {a}^{n} mod {n} = {value}; сравниваем с a={a}')
        if value != a:
            log(f'СОСТАВНОЕ: свидетель a={a}')
            return False
        log('Раунд пройден: a^n mod n = a')
    log(f'ТЕСТ ФЕРМА ПРОЙДЕН: {total} раундов. '
        'Это не доказательство простоты: числа Кармайкла могут пройти тест.')
    return True


def check_both(n, rounds=16, log=quiet):
    """Оба теста выполняются даже при отрицательном результате первого."""
    first = miller_rabin(n, rounds, log)
    second = fermat(n, rounds, log)
    log(f'ИТОГ n={n}: Миллер—Рабин={first}; Ферма={second}')
    return first and second


def factorize(n, max_divisor=1_000_000):
    """Разложение n на простые множители пробным делением до max_divisor.

    Возвращает (factors, complete): список найденных простых множителей
    (с кратностями) и флаг полноты разложения.
    """
    if n < 2:
        return [], True
    factors = []
    remainder = n
    while remainder % 2 == 0:
        factors.append(2)
        remainder //= 2
    divisor = 3
    limit = min(isqrt(remainder), max_divisor)
    while divisor <= limit:
        if remainder % divisor == 0:
            while remainder % divisor == 0:
                factors.append(divisor)
                remainder //= divisor
            limit = min(isqrt(remainder), max_divisor)
        divisor += 2
    if remainder == 1:
        return factors, True
    if remainder <= max_divisor * max_divisor or miller_rabin(remainder, rounds=16):
        factors.append(remainder)
        return factors, True
    return factors, False


def is_carmichael(n, log=quiet, max_divisor=1_000_000):
    """Проверка произвольного числа n на число Кармайкла по критерию Корсельта.

    Критерий Корсельта:
    1) n — нечётное составное число (> 2);
    2) n свободно от квадратов (все простые множители различны);
    3) для каждого простого делителя p выполняется (n - 1) mod (p - 1) == 0.

    Возвращает True, False или None (если число слишком велико для факторизации).
    """
    log(f'\nПРОВЕРКА КАРМАЙКЛА (критерий Корсельта): n={n} ({n.bit_length()} бит)')
    if n < 3 or n % 2 == 0:
        log('НЕ Кармайкл: число Кармайкла должно быть нечётным и больше 2.')
        return False
    if miller_rabin(n, rounds=16):
        log('НЕ Кармайкл: число вероятно простое, а число Кармайкла обязано быть составным.')
        return False

    factors, complete = factorize(n, max_divisor=max_divisor)
    if factors:
        log(f'Найденные простые множители: {factors}')

    if len(set(factors)) != len(factors):
        log('НЕ Кармайкл: есть повторяющийся простой множитель (не свободно от квадратов).')
        return False

    for prime in factors:
        rem = (n - 1) % (prime - 1)
        log(f'({n}−1) mod ({prime}−1) = {rem}')
        if rem != 0:
            log(f'НЕ Кармайкл: нарушен критерий Корсельта для p={prime}.')
            return False

    if not complete:
        log(f'НЕ ОПРЕДЕЛЕНО: число слишком велико для полного разложения (лимит делителя {max_divisor}).')
        return None

    if len(factors) < 3:
        log('НЕ Кармайкл: число Кармайкла имеет минимум 3 различных простых делителя.')
        return False

    log(f'ЧИСЛО КАРМАЙКЛА {n}: множители {tuple(factors)}; критерий Корсельта выполнен.')
    return True


def analyze_carmichael(n, log=quiet):
    """Проверить n на число Кармайкла и показать поведение тестов Ферма и Миллера—Рабина."""
    result = is_carmichael(n, log=log)
    if result is True:
        log('Число составное, но тест Ферма проходит для ВСЕХ взаимно простых оснований.')
        base = next(a for a in range(2, n) if gcd(a, n) == 1)
        log(f'Пример: {base}^{n} mod {n} = {pow(base, n, n)} — совпало с a={base}')
        miller_rabin(n, log=log, bases=[base])
        fermat(n, log=log, bases=[base])
        log('Ферма пропустил составное число; Миллер—Рабин обнаружил составность.')
    return result


def carmichael_demo(log=quiet):
    """Демонстрация проверки по критерию Корсельта на классических числах Кармайкла."""
    for n in (561, 1105, 1729):
        analyze_carmichael(n, log=log)
