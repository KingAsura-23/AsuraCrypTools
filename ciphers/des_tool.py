"""
DES encryption utilities using pyDes.

- Uses PKCS5 padding.
- Ciphertext is encoded/decoded as hex.
"""

from typing import Final
from pyDes import des, PAD_PKCS5
import binascii

PAD_MODE: Final = PAD_PKCS5


def desEncrypt(message: str, key: str) -> str:
    """
    Encrypt a message using DES and return hex string.

    Key must be exactly 8 characters.
    """
    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 characters long.")

    k = des(key, padmode=PAD_MODE)
    encrypted = k.encrypt(message)
    return binascii.b2a_hex(encrypted).decode("ascii")


def desDecrypt(ciphertext: str, key: str) -> str:
    """
    Decrypt a hex-encoded DES ciphertext and return the plaintext string.
    """
    if len(key) != 8:
        raise ValueError("DES key must be exactly 8 characters long.")

    k = des(key, padmode=PAD_MODE)
    decrypted = k.decrypt(binascii.a2b_hex(ciphertext))
    return decrypted.decode("utf-8")
