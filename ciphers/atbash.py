"""
Atbash Cipher
-------------
Simple substitution cipher that maps:
A ↔ Z
B ↔ Y
C ↔ X
...

It is symmetric: encrypt = decrypt.
"""

import string

ALPHABET = string.ascii_uppercase
REVERSED = ALPHABET[::-1]

ENC_TABLE = str.maketrans(ALPHABET, REVERSED)
DEC_TABLE = str.maketrans(REVERSED, ALPHABET)


def atbash_encrypt(text: str) -> str:
    """
    Apply Atbash substitution to plaintext.
    """
    return text.upper().translate(ENC_TABLE)


def atbash_decrypt(text: str) -> str:
    """
    Apply Atbash substitution to ciphertext.
    """
    return text.upper().translate(DEC_TABLE)
