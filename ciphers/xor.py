"""
XOR Cipher Suite
----------------

Includes:
- Single-byte XOR
- Repeating-key XOR
- Helpers for hex handling

This is extremely common in CTFs, malware, and encoded payloads.
"""

import itertools


def xor_single_byte(data: bytes, key: int) -> bytes:
    """
    XOR bytes using a single byte key (0–255).
    """
    return bytes([b ^ key for b in data])


def xor_repeating_key(data: bytes, key: bytes) -> bytes:
    """
    XOR bytes using a repeating multi-byte key.
    """
    result = []
    key_cycle = itertools.cycle(key)

    for b in data:
        result.append(b ^ next(key_cycle))

    return bytes(result)


def xor_hex_string(hex_string: str, key: int) -> str:
    """
    XOR a hex string with a single byte key.
    Returns hex string.
    """
    data = bytes.fromhex(hex_string)
    out = xor_single_byte(data, key)
    return out.hex()


def xor_repeating_hex(hex_string: str, key_string: str) -> str:
    """
    XOR hex string with repeating ASCII key.
    """
    data = bytes.fromhex(hex_string)
    key_bytes = key_string.encode()
    out = xor_repeating_key(data, key_bytes)
    return out.hex()
