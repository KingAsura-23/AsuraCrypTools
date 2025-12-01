import string 
from typing import Dict

ALPHABET = string.ascii_uppercase
LETTER_TO_INDEX: Dict[str, int] = {ch: i for i, ch in enumerate(ALPHABET)}
INDEX_TO_LETTER: Dict[int, str] = {i: ch for i, ch in enumerate(ALPHABET)}

def caesar_encrypt(plaintext: str, shift: int) -> str:
    plaintext = plaintext.upper()
    encrypted = []

    for char in plaintext:
        if char.isalpha():
            x = LETTER_TO_INDEX[char]
            enc = (x + shift) % 26
            encrypted.append(INDEX_TO_LETTER[enc])

        else:
            encrypted.append(char)

    return "".join(encrypted)



def caesar_decrypt(ciphertext: str, shift: int) -> str:

    ciphertext = ciphertext.upper()
    decrypted = []

    for char in ciphertext:
        if char.isalpha():
            x = LETTER_TO_INDEX[char]
            dec = (x - shift) % 26
            decrypted.append(INDEX_TO_LETTER[dec])

        else:
            decrypted.append(char)
    
    return "".join(decrypted)