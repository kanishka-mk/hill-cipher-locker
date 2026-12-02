"""Educational Hill cipher for text and lossless grayscale/RGB image demos."""

from __future__ import annotations

import math
import secrets
from typing import Any

import numpy as np
from PIL import Image

MAX_IMAGE_PIXELS = 12_000_000
Image.MAX_IMAGE_PIXELS = MAX_IMAGE_PIXELS


def _determinant(matrix: list[list[int]]) -> int:
    """Return an exact integer determinant using recursive cofactor expansion."""
    size = len(matrix)
    if size == 1:
        return matrix[0][0]
    if size == 2:
        return matrix[0][0] * matrix[1][1] - matrix[0][1] * matrix[1][0]

    total = 0
    for column, value in enumerate(matrix[0]):
        minor = [row[:column] + row[column + 1 :] for row in matrix[1:]]
        total += (-1 if column % 2 else 1) * value * _determinant(minor)
    return total


def _extended_gcd(a: int, b: int) -> tuple[int, int, int]:
    """Find gcd(a, b) and coefficients x, y such that ax + by = gcd(a, b)."""
    if b == 0:
        return a, 1, 0
    gcd_value, x1, y1 = _extended_gcd(b, a % b)
    return gcd_value, y1, x1 - (a // b) * y1


class HillCipher:
    """Encrypt text or image channels with a square Hill-cipher key.

    Text uses A=0..Z=25 modulo 26. Image channels use byte values modulo 256.
    This class is intended for learning; the Hill cipher is not secure for
    protecting real messages or images.
    """

    def __init__(self, key_matrix: Any, mode: str = "text") -> None:
        if mode not in ("text", "image"):
            raise ValueError("Mode must be 'text' or 'image'.")

        matrix = np.asarray(key_matrix)
        if matrix.ndim != 2 or matrix.shape[0] != matrix.shape[1]:
            raise ValueError("The key must be a square matrix.")
        if matrix.shape[0] not in (2, 3, 4):
            raise ValueError("Key size must be 2x2, 3x3, or 4x4.")
        if not np.issubdtype(matrix.dtype, np.integer):
            if not np.issubdtype(matrix.dtype, np.number) or not np.all(
                np.isfinite(matrix)
            ) or not np.all(matrix == np.floor(matrix)):
                raise ValueError("Key entries must be whole numbers.")

        self.mode = mode
        self.modulus = 26 if mode == "text" else 256
        self.key_matrix = np.asarray(matrix, dtype=np.int64) % self.modulus
        self.size = int(self.key_matrix.shape[0])

    def determinant(self) -> int:
        """Return the determinant of the key after reducing it modulo m."""
        return _determinant(self.key_matrix.tolist())

    def is_valid_key(self) -> bool:
        """Check that the determinant has a multiplicative inverse modulo m."""
        return math.gcd(self.determinant(), self.modulus) == 1

    def mod_inverse_matrix(self) -> np.ndarray:
        """Compute the inverse key modulo m with cofactors and extended GCD."""
        if not self.is_valid_key():
            raise ValueError(
                f"Invalid key: determinant {self.determinant()} is not coprime "
                f"with {self.modulus}."
            )

        determinant = self.determinant()
        gcd_value, determinant_inverse, _ = _extended_gcd(
            determinant % self.modulus, self.modulus
        )
        if gcd_value != 1:
            raise ValueError("The determinant has no modular inverse.")

        key = self.key_matrix.tolist()
        cofactors: list[list[int]] = []
        for row in range(self.size):
            cofactor_row = []
            for column in range(self.size):
                minor = [
                    source_row[:column] + source_row[column + 1 :]
                    for index, source_row in enumerate(key)
                    if index != row
                ]
                sign = -1 if (row + column) % 2 else 1
                cofactor_row.append(sign * _determinant(minor))
            cofactors.append(cofactor_row)

        # The adjugate is the transpose of the cofactor matrix.
        adjugate = np.asarray(cofactors, dtype=np.int64).T
        return (determinant_inverse * adjugate) % self.modulus

    @classmethod
    def generate_random_key(cls, size: int, mode: str = "text") -> np.ndarray:
        """Generate a random invertible key of size 2, 3, or 4."""
        if size not in (2, 3, 4):
            raise ValueError("Key size must be 2, 3, or 4.")
        if mode not in ("text", "image"):
            raise ValueError("Mode must be 'text' or 'image'.")

        modulus = 26 if mode == "text" else 256
        while True:
            candidate = np.asarray(
                [
                    [secrets.randbelow(modulus) for _ in range(size)]
                    for _ in range(size)
                ],
                dtype=np.int64,
            )
            if math.gcd(_determinant(candidate.tolist()), modulus) == 1:
                return candidate

    def _multiply_blocks(self, blocks: np.ndarray, matrix: np.ndarray) -> np.ndarray:
        """Treat each row as a block column vector and multiply by the key."""
        return (blocks @ matrix.T) % self.modulus

    @staticmethod
    def _letters(text: str) -> str:
        return "".join(character for character in text.upper() if "A" <= character <= "Z")

    def encrypt_text(self, text: str) -> str:
        """Strip non-letters, uppercase, pad with X, and encrypt in blocks."""
        self._require_mode("text")
        letters = self._letters(text)
        if not letters:
            return ""
        padding = (-len(letters)) % self.size
        letters += "X" * padding
        values = np.asarray([ord(character) - ord("A") for character in letters])
        blocks = values.reshape(-1, self.size)
        encrypted = self._multiply_blocks(blocks, self.key_matrix)
        return "".join(chr(int(value) + ord("A")) for value in encrypted.ravel())

    def decrypt_text(self, ciphertext: str) -> str:
        """Decrypt letters and remove trailing X padding added during encryption."""
        self._require_mode("text")
        letters = self._letters(ciphertext)
        if not letters:
            return ""
        if len(letters) % self.size:
            raise ValueError(
                f"Ciphertext length must be a multiple of the key size ({self.size})."
            )
        if not self.is_valid_key():
            raise ValueError("Cannot decrypt with an invalid key.")

        values = np.asarray([ord(character) - ord("A") for character in letters])
        blocks = values.reshape(-1, self.size)
        decrypted = self._multiply_blocks(blocks, self.mod_inverse_matrix())
        result = "".join(chr(int(value) + ord("A")) for value in decrypted.ravel())
        return result.rstrip("X")

    def get_steps(
        self, text: str, max_blocks: int = 3, decrypt: bool = False
    ) -> list[dict[str, Any]]:
        """Return text blocks and their encryption or decryption multiplication."""
        self._require_mode("text")
        if max_blocks < 0:
            raise ValueError("max_blocks cannot be negative.")
        letters = self._letters(text)
        if not letters:
            return []
        matrix = self.mod_inverse_matrix() if decrypt else self.key_matrix
        letters += "X" * ((-len(letters)) % self.size)
        values = np.asarray([ord(character) - ord("A") for character in letters])
        blocks = values.reshape(-1, self.size)
        steps = []
        for block in blocks[:max_blocks]:
            output = self._multiply_blocks(block.reshape(1, -1), matrix)[0]
            steps.append(
                {
                    "input_text": "".join(chr(int(value) + 65) for value in block),
                    "input_vector": block.copy(),
                    "key_matrix": matrix.copy(),
                    "output_vector": output.copy(),
                    "output_text": "".join(chr(int(value) + 65) for value in output),
                }
            )
        return steps

    def encrypt_image(self, image: Image.Image) -> Image.Image:
        """Encrypt each grayscale/RGB channel and preserve size for exact recovery.

        If the number of pixels is not divisible by the key size, the encrypted
        image is padded along its bottom edge. Its metadata records the original
        dimensions and the true encrypted pixel count so decryption can crop it.
        """
        self._require_mode("image")
        array, channel_count = self._image_array(image)
        width, height = image.size
        original_pixel_count = width * height
        padded_pixel_count = (
            (original_pixel_count + self.size - 1) // self.size
        ) * self.size
        output_height = (padded_pixel_count + width - 1) // width
        output_capacity = width * output_height

        if channel_count == 1:
            channel_arrays = [array.reshape(-1)]
        else:
            channel_arrays = [array[:, :, index].reshape(-1) for index in range(3)]

        encrypted_channels = []
        for channel in channel_arrays:
            padded = np.zeros(padded_pixel_count, dtype=np.int64)
            padded[:original_pixel_count] = channel
            blocks = padded.reshape(-1, self.size)
            encrypted = self._multiply_blocks(blocks, self.key_matrix).ravel()
            expanded = np.zeros(output_capacity, dtype=np.uint8)
            expanded[:padded_pixel_count] = encrypted.astype(np.uint8)
            encrypted_channels.append(expanded.reshape(output_height, width))

        if channel_count == 1:
            encrypted_array = encrypted_channels[0]
            encrypted_image = Image.fromarray(encrypted_array)
        else:
            encrypted_array = np.stack(encrypted_channels, axis=-1)
            if image.mode == "RGBA":
                encrypted_rgba = np.zeros(
                    (output_height, width, 4), dtype=np.uint8
                )
                encrypted_rgba[:, :, :3] = encrypted_array
                encrypted_rgba[:height, :, 3] = array[:, :, 3]
                encrypted_rgba[height:, :, 3] = 255
                encrypted_image = Image.fromarray(encrypted_rgba)
            else:
                encrypted_image = Image.fromarray(encrypted_array)

        encrypted_image.info.update(
            {
                "hill_original_size": f"{width},{height}",
                "hill_padded_pixel_count": str(padded_pixel_count),
                "hill_original_mode": image.mode,
            }
        )
        return encrypted_image

    def decrypt_image(
        self, image: Image.Image, original_size: tuple[int, int] | None = None
    ) -> Image.Image:
        """Decrypt an encrypted image, using its metadata to remove padding."""
        self._require_mode("image")
        if not self.is_valid_key():
            raise ValueError("Cannot decrypt with an invalid key.")
        array, channel_count = self._image_array(image)
        width, height = image.size

        metadata_size = image.info.get("hill_original_size")
        if original_size is None and metadata_size:
            try:
                original_size = tuple(int(value) for value in metadata_size.split(","))
            except (TypeError, ValueError):
                raise ValueError("Encrypted image has invalid size metadata.") from None
        if original_size is None:
            original_size = image.size
        if (
            len(original_size) != 2
            or original_size[0] <= 0
            or original_size[1] <= 0
            or original_size[0] > width
            or original_size[1] > height
        ):
            raise ValueError("Original image dimensions are invalid.")

        original_pixel_count = original_size[0] * original_size[1]
        metadata_count = image.info.get("hill_padded_pixel_count")
        if metadata_count is not None:
            try:
                padded_pixel_count = int(metadata_count)
            except (TypeError, ValueError):
                raise ValueError("Encrypted image has invalid padding metadata.") from None
        else:
            padded_pixel_count = width * height
        if (
            padded_pixel_count < original_pixel_count
            or padded_pixel_count > width * height
            or padded_pixel_count % self.size
        ):
            raise ValueError(
                "Encrypted image is missing valid Hill-cipher padding metadata."
            )

        if channel_count == 1:
            channel_arrays = [array.reshape(-1)]
        else:
            channel_arrays = [array[:, :, index].reshape(-1) for index in range(3)]

        decrypted_channels = []
        inverse = self.mod_inverse_matrix()
        for channel in channel_arrays:
            encrypted = channel[:padded_pixel_count].astype(np.int64)
            blocks = encrypted.reshape(-1, self.size)
            decrypted = self._multiply_blocks(blocks, inverse).ravel()
            decrypted_channels.append(
                decrypted[:original_pixel_count].astype(np.uint8).reshape(
                    original_size[1], original_size[0]
                )
            )

        if channel_count == 1:
            return Image.fromarray(decrypted_channels[0])
        rgb = np.stack(decrypted_channels, axis=-1)
        if image.mode == "RGBA":
            alpha = array[: original_size[1], : original_size[0], 3]
            return Image.fromarray(np.dstack((rgb, alpha)))
        return Image.fromarray(rgb)

    def _require_mode(self, expected: str) -> None:
        if self.mode != expected:
            raise ValueError(f"This operation requires {expected!r} mode.")

    @staticmethod
    def _image_array(image: Image.Image) -> tuple[np.ndarray, int]:
        if image.mode not in ("L", "RGB", "RGBA"):
            raise ValueError("Image must be grayscale (L), RGB, or RGBA.")
        if image.width * image.height > MAX_IMAGE_PIXELS:
            raise ValueError(
                f"Image dimensions exceed the {MAX_IMAGE_PIXELS:,}-pixel safety limit."
            )
        array = np.asarray(image, dtype=np.uint8)
        return array, 1 if image.mode == "L" else 3
