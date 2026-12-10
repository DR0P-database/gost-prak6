import unittest
from dataclasses import replace
from math import isqrt
from unittest.mock import patch
from gostlab.attacks import (
    ATTACK_SCENARIOS,
    attack_mitm_channel,
    attack_mitm_key_substitution,
    attack_nonce_reuse,
    attack_receiver_tampering,
    attack_sender_repudiation,
)
from pygost import gost341194
from gostlab.gost_hash import SBOX, gost3411_94, gost3411_94_hex
from gostlab.number_theory import (
    analyze_carmichael,
    carmichael_demo,
    factorize,
    fermat,
    inverse,
    is_carmichael,
    miller_rabin,
)
from gostlab.signature import (
    KeyPair,
    PublicKey,
    Signature,
    generate_keys,
    hash_message,
    hash_residue,
    sign,
    verify,
)


class GostHashTests(unittest.TestCase):
    def test_official_rfc5831_test_vectors(self):
        vectors = [
            (b'', 'ce85b99cc46752fffee35cab9a7b0278abb4c2d2055cff685af4912c49490f8d'),
            (
                b'This is message, length=32 bytes',
                'b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa',
            ),
            (
                b'Suppose the original message has length = 50 bytes',
                '471aba57a60a770d3a76130635c1fbea4ef14de51f78b4ae57dd893b62f55208',
            ),
        ]
        for data, expected in vectors:
            digest_bytes = gost3411_94(data)
            self.assertEqual(len(digest_bytes), 32)
            self.assertEqual(gost3411_94_hex(data), expected)

    def test_matches_pygost_backend(self):
        sample = 'Проверка pygost ГОСТ Р 34.11-94'.encode('utf-8')
        expected = gost341194.new(sample, sbox=SBOX)
        self.assertEqual(gost3411_94(sample), expected.digest())
        self.assertEqual(gost3411_94_hex(sample), expected.hexdigest())
        self.assertEqual(gost3411_94(bytearray(sample)), expected.digest())


class ArithmeticTests(unittest.TestCase):
    def test_small_numbers_against_trial_division(self):
        for n in range(-3, 250):
            expected = n >= 2 and all(n % d for d in range(2, isqrt(max(n, 0)) + 1))
            bases = list(range(2, n - 1)) if n >= 5 and n % 2 else None
            self.assertEqual(miller_rabin(n, bases=bases), expected, n)
            self.assertEqual(fermat(n, bases=bases), expected, n)

    def test_large_prime_and_composites(self):
        prime = 2**521 - 1  # Известное простое Мерсенна; больше 256 бит.
        for test in (miller_rabin, fermat):
            self.assertTrue(test(prime, bases=[2, 3, 5, 7, 11]))
            self.assertFalse(test(prime * 101, bases=[101]))
            self.assertFalse(test(2**512))

    def test_carmichael_korselt_criterion(self):
        for n in (561, 1105, 1729, 2465, 2821, 6601, 8911):
            self.assertTrue(is_carmichael(n), f'{n} должно быть числом Кармайкла')
            self.assertEqual(pow(2, n, n), 2)
            self.assertFalse(miller_rabin(n, bases=[2]))
            self.assertTrue(fermat(n, bases=[2]))

        # Простые, чётные, с квадратами делителей и обычные составные (включая 341 = 11*31).
        for n in (-5, 0, 1, 2, 3, 4, 9, 15, 17, 25, 45, 311, 341, 560, 3 * 3 * 11 * 17):
            self.assertFalse(is_carmichael(n), f'{n} не является числом Кармайкла')

        # Слишком большое составное число при маленьком лимите делителя → None.
        self.assertIsNone(is_carmichael(10007 * 10009, max_divisor=100))

    def test_factorize_and_carmichael_demo(self):
        self.assertEqual(factorize(561), ([3, 11, 17], True))
        self.assertEqual(factorize(360), ([2, 2, 2, 3, 3, 5], True))

        lines = []
        self.assertTrue(analyze_carmichael(2465, lines.append))
        self.assertTrue(any('ЧИСЛО КАРМАЙКЛА 2465' in line for line in lines))

        demo_lines = []
        carmichael_demo(demo_lines.append)
        self.assertEqual(sum('ЧИСЛО КАРМАЙКЛА' in line for line in demo_lines), 3)

    def test_inverse(self):
        self.assertEqual(inverse(11, 31), 17)
        with self.assertRaises(ValueError):
            inverse(3, 9)


class SignatureTests(unittest.TestCase):
    def setUp(self):
        self.keys = KeyPair(PublicKey(311, 31, 260, 13), 8)

    def test_practice_example(self):
        # Контроль формулы с листка: h=11, k=19 → r=12, s=26.
        public = self.keys.public
        r = pow(public.a, 19, public.p) % public.q
        s = (8 * r + 19 * 11) % public.q
        self.assertEqual((r, s), (12, 26))
        v = inverse(11, 31)
        u = (pow(260, s * v % 31, 311) * pow(13, (31 - r) * v % 31, 311) % 311) % 31
        self.assertEqual(u, r)

    def test_exchange_and_tampering(self):
        packet = sign('Сообщение 📨', self.keys)
        self.assertTrue(verify(packet, self.keys.public))
        self.assertFalse(verify(replace(packet, message='Подмена'), self.keys.public))
        self.assertFalse(verify(replace(packet, digest='0' * 64), self.keys.public))
        changed_s = packet.signature.s % (self.keys.public.q - 1) + 1
        self.assertFalse(verify(replace(packet, signature=Signature(packet.signature.r, changed_s)), self.keys.public))
        for bad in [Signature(0, 1), Signature(1, 0), Signature(31, 1), Signature(1, -1)]:
            self.assertFalse(verify(replace(packet, signature=bad), self.keys.public))

    def test_gost_hash_and_zero_rule(self):
        digest = hash_message('This is message, length=32 bytes')
        self.assertEqual(digest, 'b1c466d37519b82e8319819ff32595e047a28cb6f83eff1c6916a815a637fffa')
        self.assertEqual(len(bytes.fromhex(digest)) * 8, 256)
        self.assertEqual(hash_residue('0' * 64, 31), 1)
        with patch('gostlab.signature.hash_message', return_value='0' * 64):
            packet = sign('нулевой остаток', self.keys)
            self.assertTrue(verify(packet, self.keys.public))

    def test_generated_keys_and_complete_trace(self):
        lines = []
        keys = generate_keys(64, 32, 8, lines.append)
        key = keys.public
        self.assertEqual(key.p.bit_length(), 64)
        self.assertEqual(key.q.bit_length(), 32)
        self.assertEqual((key.p - 1) % key.q, 0)
        self.assertEqual(pow(key.a, key.q, key.p), 1)
        self.assertNotEqual(key.a, 1)
        self.assertTrue(verify(sign('Обмен с новыми ключами', keys), key))
        self.assertTrue(any('ДИАГНОСТИКА СИСТЕМЫ' in line for line in lines))
        self.assertTrue(any('МИЛЛЕР' in line for line in lines))
        self.assertTrue(any('ФЕРМА' in line for line in lines))

    def test_cancellation_and_invalid_parameters(self):
        with self.assertRaises(InterruptedError):
            generate_keys(cancelled=lambda: True)
        with self.assertRaises(ValueError):
            generate_keys(32, 32)


class AttackTests(unittest.TestCase):
    def setUp(self):
        self.keys = KeyPair(PublicKey(311, 31, 260, 13), 8)
        self.message = 'Перевести 1000 руб. на счёт Боба'

    def test_nonce_reuse_recovers_secret_key(self):
        lines = []
        result = attack_nonce_reuse(self.keys, self.message, lines.append)
        self.assertTrue(result.succeeded)
        self.assertTrue(any('истинный x=8' in line for line in lines))

    def test_receiver_tampering_is_detected(self):
        result = attack_receiver_tampering(self.keys, self.message)
        self.assertFalse(result.succeeded)

    def test_sender_repudiation_fails(self):
        result = attack_sender_repudiation(self.keys, self.message)
        self.assertFalse(result.succeeded)

    def test_mitm_channel_is_detected(self):
        result = attack_mitm_channel(self.keys, self.message)
        self.assertFalse(result.succeeded)

    def test_mitm_key_substitution_succeeds(self):
        result = attack_mitm_key_substitution(self.keys, self.message)
        self.assertTrue(result.succeeded)

    def test_scenarios_registry_complete(self):
        self.assertEqual(len(ATTACK_SCENARIOS), 5)


if __name__ == '__main__':
    unittest.main()
