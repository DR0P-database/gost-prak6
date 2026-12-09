"""Демонстрация криптографических атак на ЭЦП ГОСТ Р 34.10-94.

Содержит сценарии атак сторон (отправитель/получатель) и атак «человек посередине» (MITM).
Все криптографические операции переиспользуются из signature.py и number_theory.py.
"""
from dataclasses import dataclass, replace
from . import system_random
from .number_theory import inverse, quiet
from .signature import (
    KeyPair,
    PublicKey,
    hash_message,
    hash_residue,
    sign,
    verify,
)


@dataclass(frozen=True)
class AttackResult:
    """Итог запуска сценария атаки."""
    name: str
    succeeded: bool
    summary: str


def _pick_reusable_messages_and_k(keys: KeyPair, base_message: str):
    """Подобрать второе сообщение с другим h mod q и общий k с ненулевыми r, s1, s2."""
    public = keys.public
    h1 = hash_residue(hash_message(base_message), public.q)

    second_message = None
    h2 = None
    for idx in range(1, 256):
        candidate = f'{base_message} [документ №{idx + 1}]'
        candidate_h = hash_residue(hash_message(candidate), public.q)
        if candidate_h != h1:
            second_message = candidate
            h2 = candidate_h
            break
    if second_message is None:
        raise ValueError('Не удалось подобрать сообщение с отличным хешем mod q')

    for _ in range(1024):
        k = system_random.randbelow(public.q - 1) + 1
        r = pow(public.a, k, public.p) % public.q
        s1 = (keys.x * r + k * h1) % public.q
        s2 = (keys.x * r + k * h2) % public.q
        if r and s1 and s2:
            return second_message, k
    raise ValueError('Не удалось подобрать общий k с ненулевой подписью')


def attack_nonce_reuse(keys: KeyPair, message: str, log=quiet) -> AttackResult:
    """Атака получателя: повторное использование одноразового k → кража секретного ключа x."""
    name = 'Получатель: повторное использование k (кража x)'
    public = keys.public
    q = public.q
    log(f'\n=== АТАКА: {name} ===')
    log('Условие: отправитель нарушил правило ГОСТ и подписал 2 разных сообщения с одним k.')

    second_message, shared_k = _pick_reusable_messages_and_k(keys, message)
    log(f'\n1) Отправитель подписывает m1 = "{message}" с k={shared_k}:')
    p1 = sign(message, keys, log, k=shared_k)
    log(f'\n2) Отправитель подписывает m2 = "{second_message}" с ТЕМ ЖЕ k={shared_k}:')
    p2 = sign(second_message, keys, log, k=shared_k)

    h1 = hash_residue(p1.digest, q)
    h2 = hash_residue(p2.digest, q)
    r = p1.signature.r
    s1, s2 = p1.signature.s, p2.signature.s

    log('\n3) Получатель видит одинаковое r в двух подписях и вычисляет k и x:')
    log(f'r1 = r2 = {r}; s1 = {s1}, s2 = {s2}; h1 = {h1}, h2 = {h2}')
    dh = (h1 - h2) % q
    ds = (s1 - s2) % q
    inv_dh = inverse(dh, q, log)
    recovered_k = (ds * inv_dh) % q
    log(f'k = (s1 − s2) * (h1 − h2)^(-1) mod q = {recovered_k} (истинный k={shared_k})')

    inv_r = inverse(r, q, log)
    recovered_x = ((s1 - recovered_k * h1) * inv_r) % q
    log(f'x = (s1 − k*h1) * r^(-1) mod q = {recovered_x} (истинный x={keys.x})')

    forged_text = 'ПОДДЕЛКА: перевести все средства на счёт получателя'
    log(f'\n4) Получатель подделывает подпись под "{forged_text}" с украденным x={recovered_x}:')
    stolen_keys = KeyPair(public, recovered_x)
    forged_packet = sign(forged_text, stolen_keys, log)
    log('\n5) Проверка поддельной подписи по открытому ключу отправителя:')
    valid = verify(forged_packet, public, log)

    succeeded = valid and recovered_x == keys.x
    summary = (
        f'АТАКА УДАЛАСЬ: секретный ключ x={recovered_x} восстановлен, поддельная подпись принята.'
        if succeeded
        else 'Атака не удалась.'
    )
    log(f'ИТОГ: {summary}')
    return AttackResult(name=name, succeeded=succeeded, summary=summary)


def attack_receiver_tampering(keys: KeyPair, message: str, log=quiet) -> AttackResult:
    """Атака получателя: изменение текста документа при сохранении подписи отправителя."""
    name = 'Получатель: подмена текста документа'
    log(f'\n=== АТАКА: {name} ===')
    log(f'1) Отправитель подписывает исходное сообщение: "{message}"')
    packet = sign(message, keys, log)

    tampered_text = f'{message} [ИЗМЕНЕНО ПОЛУЧАТЕЛЕМ: сумма ×10]'
    tampered_digest = hash_message(tampered_text)
    tampered_packet = replace(packet, message=tampered_text, digest=tampered_digest)
    log(f'\n2) Получатель меняет текст на "{tampered_text}" и пересчитывает хеш, оставляя (r, s):')
    log('3) Арбитр проверяет подпись по открытому ключу отправителя:')
    valid = verify(tampered_packet, keys.public, log)

    summary = (
        'АТАКА УДАЛАСЬ: подмена не обнаружена!'
        if valid
        else 'АТАКА ОТРАЖЕНА: проверка выявила подмену текста (u ≠ r).'
    )
    log(f'ИТОГ: {summary}')
    return AttackResult(name=name, succeeded=valid, summary=summary)


def attack_sender_repudiation(keys: KeyPair, message: str, log=quiet) -> AttackResult:
    """Попытка отправителя отказаться от своей подписи (проверка неотрекаемости)."""
    name = 'Отправитель: попытка отказа от подписи'
    log(f'\n=== АТАКА: {name} ===')
    log(f'1) Отправитель подписывает документ "{message}" своим закрытым ключом x:')
    packet = sign(message, keys, log)

    log('\n2) Позже отправитель заявляет: «Я не подписывал это сообщение!».')
    log('3) Получатель предъявляет пакет арбитру для проверки по доверенному открытому ключу y:')
    valid = verify(packet, keys.public, log)

    succeeded = not valid
    summary = (
        'АТАКА ОТРАЖЕНА (неотрекаемость): открытый ключ y доказывает авторство отправителя.'
        if valid
        else 'Подпись не подтвердилась.'
    )
    log(f'ИТОГ: {summary}')
    return AttackResult(name=name, succeeded=succeeded, summary=summary)


def attack_mitm_channel(keys: KeyPair, message: str, log=quiet) -> AttackResult:
    """MITM в канале: перехватчик меняет пакет на лету, но не может подменить доверенный ключ y."""
    name = 'MITM (в канале): подмена пакета при доверенном ключе y'
    log(f'\n=== АТАКА: {name} ===')
    log(f'1) Отправитель подписывает "{message}" и отправляет по открытому каналу:')
    packet = sign(message, keys, log)

    intercepted_text = 'ПЕРЕХВАТ MITM: изменить реквизиты на счёт Евы'
    eve_digest = hash_message(intercepted_text)
    tampered = replace(packet, message=intercepted_text, digest=eve_digest)
    log(f'\n2) Ева перехватывает пакет, меняет сообщение на "{intercepted_text}" и обновляет хеш.')
    log('   Секретный ключ x Еве неизвестен, поэтому подпись (r, s) остаётся старой.')
    log('\n3) Получатель проверяет пакет по доверенному открытому ключу отправителя:')
    valid = verify(tampered, keys.public, log)

    summary = (
        'АТАКА УДАЛАСЬ: подмена не обнаружена!'
        if valid
        else 'АТАКА ОТРАЖЕНА: без знания x перехватчик не смог подделать (r, s).'
    )
    log(f'ИТОГ: {summary}')
    return AttackResult(name=name, succeeded=valid, summary=summary)


def attack_mitm_key_substitution(keys: KeyPair, message: str, log=quiet) -> AttackResult:
    """Классический MITM: подмена открытого ключа y в недоверенном канале."""
    name = 'MITM (подмена ключа y): обход проверки без сертификата'
    public = keys.public
    log(f'\n=== АТАКА: {name} ===')
    log('Условие: открытый ключ y передаётся по незащищённому каналу без сертификата/УЦ.')

    # Ева создаёт свою пару ключей на тех же общих параметрах (p, q, a).
    x_eve = system_random.randbelow(public.q - 1) + 1
    if x_eve == keys.x and public.q > 2:
        x_eve = (x_eve % (public.q - 1)) + 1
    y_eve = pow(public.a, x_eve, public.p)
    eve_public = PublicKey(public.p, public.q, public.a, y_eve)
    eve_keys = KeyPair(eve_public, x_eve)

    log(f'1) Ева генерирует свою пару: x_eve={x_eve}, y_eve={y_eve}')
    log(f'   и подменяет открытый ключ отправителя у получателя: y={public.y} → y_eve={y_eve}.')

    log(f'\n2) Отправитель подписывает исходное сообщение "{message}":')
    sign(message, keys, log)

    eve_message = 'MITM-ПОДМЕНА: перевести деньги на счёт Евы'
    log(f'\n3) Ева перехватывает пакет, подменяет текст на "{eve_message}" и подписывает своим x_eve:')
    eve_packet = sign(eve_message, eve_keys, log)

    log('\n4) Получатель проверяет подпись с подменённым ключом y_eve:')
    valid = verify(eve_packet, eve_public, log)

    summary = (
        'АТАКА УДАЛАСЬ: получатель получил «ПОДПИСЬ ВЕРНА» на подменённом сообщении! '
        'Вывод: открытый ключ y обязан передаваться по доверенному каналу (PKI/сертификат).'
        if valid
        else 'Атака не удалась.'
    )
    log(f'ИТОГ: {summary}')
    return AttackResult(name=name, succeeded=valid, summary=summary)


ATTACK_SCENARIOS = (
    (
        'Получатель: повторный k (кража x)',
        'Две подписи с одним k → восстановление секретного ключа x и подделка подписи.',
        attack_nonce_reuse,
    ),
    (
        'Получатель: подмена текста',
        'Получатель меняет текст документа со старой подписью → проверка выявляет подмену.',
        attack_receiver_tampering,
    ),
    (
        'Отправитель: отказ от подписи',
        'Отправитель отрицает авторство → открытый ключ y доказывает неотрекаемость.',
        attack_sender_repudiation,
    ),
    (
        'MITM в канале (доверенный y)',
        'Ева меняет сообщение и хеш на лету → проверка отклоняет пакет (u ≠ r).',
        attack_mitm_channel,
    ),
    (
        'MITM с подменой открытого ключа y',
        'Ева подменяет y на y_eve и подписывает своё сообщение → получатель верит подделке!',
        attack_mitm_key_substitution,
    ),
)
