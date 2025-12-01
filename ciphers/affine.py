"""
Affine cipher implementation over the English alphabet (A–Z).
"""

import string
from typing import Dict, Optional

ALPHABET = string.ascii_uppercase
LETTER_TO_INDEX: Dict[str, int] = {ch: i for i, ch in enumerate(ALPHABET)}
INDEX_TO_LETTER: Dict[int, str] = {i: ch for i, ch in enumerate(ALPHABET)}
MODULUS = 26


def mod_inverse(a: int, m: int) -> Optional[int]:
    """
    Brute-force modular inverse: find x such that (a * x) % m == 1.
    Returns None if no inverse exists.
    """
    for x in range(1, m):
        if (a * x) % m == 1:
            return x
    return None


def affineEncrypt(plaintext: str, a: int, b: int) -> str:
    """
    Encrypt using the affine cipher: E(x) = (a*x + b) mod 26.

    Parameters
    ----------
    plaintext : str
    a : int
        Must be coprime with 26.
    b : int
    """
    plaintext = plaintext.upper()
    encrypted_chars = []

    for char in plaintext:
        if char.isalpha():
            p = LETTER_TO_INDEX[char]
            c = (a * p + b) % MODULUS
            encrypted_chars.append(INDEX_TO_LETTER[c])
        else:
            encrypted_chars.append(char)

    return "".join(encrypted_chars)


def affineDecrypt(ciphertext: str, a: int, b: int) -> str:
    """
    Decrypt affine cipher: D(x) = a_inv * (x - b) mod 26.

    Returns an error message if 'a' has no modular inverse mod 26.
    """
    ciphertext = ciphertext.upper()
    decrypted_chars = []

    a_inv = mod_inverse(a, MODULUS)
    if a_inv is None:
        return "Error: No modular inverse for this 'a' value (must be coprime with 26)."

    for char in ciphertext:
        if char.isalpha():
            c = LETTER_TO_INDEX[char]
            p = (a_inv * (c - b)) % MODULUS
            decrypted_chars.append(INDEX_TO_LETTER[p])
        else:
            decrypted_chars.append(char)

    return "".join(decrypted_chars)
