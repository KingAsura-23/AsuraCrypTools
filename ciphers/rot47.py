"""
ROT-47 Cipher
-------------
Shifts each visible ASCII character by 47 positions.

Characters affected:
! to ~ (decimal 33 to 126)

Common in CTFs and puzzles.
"""

def rot47_encrypt(text: str) -> str:
    result = []
    for char in text:
        code = ord(char)
        if 33 <= code <= 126:  # visible ASCII
            result.append(chr(33 + ((code - 33 + 47) % 94)))
        else:
            result.append(char)
    return "".join(result)


def rot47_decrypt(text: str) -> str:
    # ROT47 is symmetric: encrypt == decrypt
    return rot47_encrypt(text)
