"""
AES encryption utilities (CFB mode) using PyCryptodome.
"""

from typing import Final
from Cryptodome.Cipher import AES
from Cryptodome.Hash import SHA256
from Cryptodome.Random import get_random_bytes
import base64

BLOCK_SIZE: Final[int] = AES.block_size


def _derive_key(password: str) -> bytes:
    return SHA256.new(password.encode("utf-8")).digest()


def aesEncrypt(message: str, password: str) -> str:
    key = _derive_key(password)
    iv = get_random_bytes(BLOCK_SIZE)
    cipher = AES.new(key, AES.MODE_CFB, iv)
    encrypted = cipher.encrypt(message.encode("utf-8"))
    return base64.b64encode(iv + encrypted).decode("utf-8")


def aesDecrypt(ciphertext: str, password: str) -> str:
    key = _derive_key(password)
    data = base64.b64decode(ciphertext)
    iv = data[:BLOCK_SIZE]
    cipher = AES.new(key, AES.MODE_CFB, iv)
    plaintext = cipher.decrypt(data[BLOCK_SIZE:])
    return plaintext.decode("utf-8")
