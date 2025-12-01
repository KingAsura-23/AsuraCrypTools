"""
Monoalphabetic substitution helper + very simple frequency-based guess.
"""

import string
from collections import Counter
from typing import Dict

ENGLISH_FREQ: Dict[str, float] = {
    "E": 12.7, "T": 9.1, "A": 8.2, "O": 7.5, "I": 7.0, "N": 6.7, "S": 6.3,
    "H": 6.1, "R": 6.0, "D": 4.3, "L": 4.0, "C": 2.8, "U": 2.8, "M": 2.4,
    "W": 2.4, "F": 2.2, "G": 2.0, "Y": 2.0, "P": 1.9, "B": 1.5, "V": 1.0,
    "K": 0.8, "X": 0.2, "Q": 0.1, "J": 0.1, "Z": 0.1,
}


def mono_decrypt(ciphertext: str, keymap: str) -> str:
    """
    Decrypt with a monoalphabetic substitution.

    keymap: 26-character string giving the mapping for A–Z.
    """
    if len(keymap) != 26:
        raise ValueError("keymap must be 26 characters long.")

    table = str.maketrans(string.ascii_uppercase, keymap.upper())
    return ciphertext.upper().translate(table)


def mono_frequency_guess(ciphertext: str) -> str:
    """
    Very basic frequency-analysis guess: maps the most frequent ciphertext
    letters to the most frequent English letters.
    """
    cipher_freq = Counter(c for c in ciphertext.upper() if c.isalpha())
    sorted_cipher = [p[0] for p in cipher_freq.most_common()]
    sorted_english = [
        p[0] for p in sorted(ENGLISH_FREQ.items(), key=lambda x: -x[1])
    ]

    mapping: Dict[str, str] = {
        c: sorted_english[i] if i < len(sorted_english) else c
        for i, c in enumerate(sorted_cipher)
    }

    key = "".join(mapping.get(ch, ch) for ch in string.ascii_uppercase)
    return mono_decrypt(ciphertext, key)
