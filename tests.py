"""Small standard-library test suite for the Hill Cipher Locker."""

import unittest

import numpy as np
from PIL import Image

from hill_cipher import HillCipher, MAX_IMAGE_PIXELS


class HillCipherTests(unittest.TestCase):
    def test_text_round_trip_for_each_supported_size(self):
        message = "MEET ME AT THE LIBRARY"
        for size in (2, 3, 4):
            with self.subTest(size=size):
                cipher = HillCipher.generate_random_key(size, "text")
                locker = HillCipher(cipher, mode="text")
                encrypted = locker.encrypt_text(message)
                self.assertEqual(locker.decrypt_text(encrypted), "MEETMEATTHELIBRARY")

    def test_image_round_trip_for_each_size_and_mode(self):
        generator = np.random.default_rng(42)
        for size in (2, 3, 4):
            key = HillCipher.generate_random_key(size, "image")
            locker = HillCipher(key, mode="image")
            for mode, shape in (("L", (7, 11)), ("RGB", (7, 11, 3))):
                with self.subTest(size=size, mode=mode):
                    pixels = generator.integers(0, 256, shape, dtype=np.uint8)
                    original = Image.fromarray(pixels)
                    encrypted = locker.encrypt_image(original)
                    decrypted = locker.decrypt_image(encrypted)
                    self.assertEqual(decrypted.mode, original.mode)
                    self.assertEqual(decrypted.size, original.size)
                    np.testing.assert_array_equal(
                        np.asarray(decrypted), np.asarray(original)
                    )

    def test_invalid_keys_are_rejected(self):
        for mode, key in (
            ("text", [[2, 0], [0, 2]]),
            ("image", [[2, 0], [0, 2]]),
        ):
            with self.subTest(mode=mode):
                cipher = HillCipher(key, mode=mode)
                self.assertFalse(cipher.is_valid_key())
                with self.assertRaises(ValueError):
                    cipher.mod_inverse_matrix()
                if mode == "image":
                    with self.assertRaises(ValueError):
                        cipher.decrypt_image(Image.new("L", (2, 2)))

    def test_image_requires_padding_metadata_when_size_is_not_block_aligned(self):
        key = HillCipher.generate_random_key(3, "image")
        cipher = HillCipher(key, mode="image")
        with self.assertRaisesRegex(ValueError, "padding metadata"):
            cipher.decrypt_image(Image.new("L", (2, 2)))

    def test_image_over_pixel_limit_is_rejected(self):
        cipher = HillCipher(HillCipher.generate_random_key(2, "image"), mode="image")
        image = Image.new("L", (MAX_IMAGE_PIXELS + 1, 1))
        with self.assertRaisesRegex(ValueError, "safety limit"):
            cipher.encrypt_image(image)

    def test_text_strips_non_letters_and_uppercases(self):
        cipher = HillCipher([[3, 3], [2, 5]])
        self.assertEqual(cipher.encrypt_text("help"), "HIAT")
        self.assertEqual(cipher.decrypt_text("HIAT"), "HELP")


if __name__ == "__main__":
    unittest.main(verbosity=2)
