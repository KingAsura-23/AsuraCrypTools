"""
Encoding & Decoding Suite
-------------------------

Includes:
- Base64 encode/decode
- Hex encode/decode
- URL encode/decode
- ROT13 (simple)
- ASCII <-> Hex
- ASCII <-> Binary

Very important for CTFs, Malware reverse engineering, and crypto puzzles.
"""

import base64
import binascii
import urllib.parse
import codecs


# --------------------------
# Base64
# --------------------------
def b64_encode(text: str) -> str:
    return base64.b64encode(text.encode()).decode()


def b64_decode(text: str) -> str:
    return base64.b64decode(text.encode()).decode(errors="ignore")


# --------------------------
# Hex
# --------------------------
def hex_encode(text: str) -> str:
    return text.encode().hex()


def hex_decode(text: str) -> str:
    return bytes.fromhex(text).decode(errors="ignore")


# --------------------------
# URL encoding
# --------------------------
def url_encode(text: str) -> str:
    return urllib.parse.quote(text)


def url_decode(text: str) -> str:
    return urllib.parse.unquote(text)


# --------------------------
# ROT13 (text only)
# --------------------------
def rot13(text: str) -> str:
    return codecs.encode(text, "rot_13")


# --------------------------
# ASCII ↔ Hex
# --------------------------
def ascii_to_hex(text: str) -> str:
    return text.encode().hex()


def hex_to_ascii(hex_string: str) -> str:
    return bytes.fromhex(hex_string).decode(errors="ignore")


# --------------------------
# ASCII ↔ Binary
# --------------------------
def ascii_to_bin(text: str) -> str:
    return " ".join(format(ord(c), "08b") for c in text)


def bin_to_ascii(binary_string: str) -> str:
    try:
        chars = binary_string.split()
        return "".join(chr(int(b, 2)) for b in chars)
    except:
        return ""
