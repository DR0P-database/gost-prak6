import unittest
from unittest.mock import patch
from gostlab import system_random


class SystemRandomTests(unittest.TestCase):
    def test_system_profile_detection(self):
        profile = system_random.detect_system_profile()
        self.assertIn(profile.cpu_bits, (32, 64))
        self.assertEqual(profile.word_bytes * 8, profile.cpu_bits)
        self.assertEqual(profile.hash_block_bits, 256)
        self.assertEqual(profile.blocks_for(0), 0)
        self.assertEqual(profile.blocks_for(256), 1)
        self.assertEqual(profile.blocks_for(512), 2)
        self.assertEqual(profile.blocks_for(513), 3)
        self.assertGreaterEqual(profile.words_for(512), 8)
        lines = profile.summary_lines(512, 256)
        self.assertTrue(any(f'{profile.cpu_bits} бит' in line for line in lines))
        self.assertTrue(any('ГОСТ Р 34.11-94' in line for line in lines))
        self.assertFalse(any('(а)' in line for line in lines))
        self.assertTrue(any('машинных слов' in line or 'машинное слово' in line for line in lines))

    def test_binary_measurement_packing(self):
        packed = system_random._pack_measurements([1, 2, 3])
        self.assertEqual(len(packed), 3 * system_random._PROFILE.word_bytes)

    def test_bounds_and_invalid_inputs(self):
        self.assertEqual(system_random.randbits(0), 0)
        self.assertEqual(system_random.randbelow(1), 0)
        for bits in (1, 8, 32, 256, 513):
            value = system_random.randbits(bits)
            self.assertGreaterEqual(value, 0)
            self.assertLess(value, 1 << bits)
        for limit in (2, 3, 31, 1000):
            for _ in range(20):
                value = system_random.randbelow(limit)
                self.assertGreaterEqual(value, 0)
                self.assertLess(value, limit)
        for limit in (0, -1):
            with self.assertRaises(ValueError):
                system_random.randbelow(limit)
        with self.assertRaises(ValueError):
            system_random.randbits(-1)

    def test_large_number_uses_multiple_blocks(self):
        with patch.object(system_random, '_next_block', return_value=b'\xff' * 32) as block:
            self.assertEqual(system_random.randbits(513), (1 << 513) - 1)
            self.assertEqual(block.call_count, 3)

    def test_out_of_range_value_is_rejected(self):
        with patch.object(system_random, 'randbits', side_effect=[7, 4]) as source:
            self.assertEqual(system_random.randbelow(5), 4)
            self.assertEqual(source.call_count, 2)


if __name__ == '__main__':
    unittest.main()
