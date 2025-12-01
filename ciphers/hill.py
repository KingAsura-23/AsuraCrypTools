"""
Hill Cipher (2x2 Matrix Version)
--------------------------------
Encryption:  C = K * P  (mod 26)
Decryption:  P = K_inv * C (mod 26)

Where:
- K is a 2x2 key matrix
- K_inv is its modular inverse mod 26
- P, C are 2-element column vectors representing letters (0–25)

This implementation:
- Supports 2-letter blocks
- Auto-pads odd-length plaintext with 'X'
- Validates invertibility of the key
"""

import string
from typing import List, Tuple

ALPHABET = string.ascii_uppercase
LETTER_TO_INDEX = {ch: i for i, ch in enumerate(ALPHABET)}
INDEX_TO_LETTER = {i: ch for i, ch in enumerate(ALPHABET)}


# ---------------------------------------------
# Matrix helpers
# ---------------------------------------------
def det_2x2(mat: List[List[int]]) -> int:
    """Determinant of a 2x2 matrix."""
    return mat[0][0] * mat[1][1] - mat[0][1] * mat[1][0]


def mod_inverse(a: int, m: int) -> int:
    """Modular inverse using brute force."""
    a %= m
    for x in range(m):
        if (a * x) % m == 1:
            return x
    return None


def invert_key_matrix(mat: List[List[int]]) -> List[List[int]]:
    """Return modular inverse of 2x2 matrix mod 26."""
    det = det_2x2(mat)
    det_inv = mod_inverse(det, 26)
    if det_inv is None:
        raise ValueError("Key matrix is not invertible modulo 26.")

    # adjugate matrix
    a, b = mat[0]
    c, d = mat[1]
    adj = [[d, -b], [-c, a]]

    # apply inverse determinant
    inv = [[(det_inv * adj[r][c]) % 26 for c in range(2)] for r in range(2)]
    return inv


# ---------------------------------------------
# Text helpers
# ---------------------------------------------
def process_text(text: str) -> str:
    """Keep only A–Z, uppercase, pad with X if odd length."""
    cleaned = "".join(ch for ch in text.upper() if ch.isalpha())
    if len(cleaned) % 2 == 1:
        cleaned += "X"
    return cleaned


# ---------------------------------------------
# Encryption
# ---------------------------------------------
def hill_encrypt(plaintext: str, key_matrix: List[List[int]]) -> str:
    text = process_text(plaintext)
    result = ""

    for i in range(0, len(text), 2):
        p1, p2 = LETTER_TO_INDEX[text[i]], LETTER_TO_INDEX[text[i+1]]

        # matrix multiplication
        c1 = (key_matrix[0][0] * p1 + key_matrix[0][1] * p2) % 26
        c2 = (key_matrix[1][0] * p1 + key_matrix[1][1] * p2) % 26

        result += INDEX_TO_LETTER[c1] + INDEX_TO_LETTER[c2]

    return result


# ---------------------------------------------
# Decryption
# ---------------------------------------------
def hill_decrypt(ciphertext: str, key_matrix: List[List[int]]) -> str:
    text = process_text(ciphertext)
    inv = invert_key_matrix(key_matrix)
    result = ""

    for i in range(0, len(text), 2):
        c1, c2 = LETTER_TO_INDEX[text[i]], LETTER_TO_INDEX[text[i+1]]

        # matrix multiplication with inverse matrix
        p1 = (inv[0][0] * c1 + inv[0][1] * c2) % 26
        p2 = (inv[1][0] * c1 + inv[1][1] * c2) % 26

        result += INDEX_TO_LETTER[p1] + INDEX_TO_LETTER[p2]

    return result


# ---------------------------------------------
# Key builder (optional convenience)
# ---------------------------------------------
def key_from_string(s: str) -> List[List[int]]:
    """
    Build a 2x2 matrix from the FIRST 4 letters of a key string.
    Non-letters ignored.
    """
    cleaned = [LETTER_TO_INDEX[ch] for ch in s.upper() if ch.isalpha()]
    if len(cleaned) < 4:
        raise ValueError("Key must contain at least 4 letters.")
    return [[cleaned[0], cleaned[1]], [cleaned[2], cleaned[3]]]
