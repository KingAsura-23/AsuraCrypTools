"""
Playfair Cipher
---------------
A digraph substitution cipher using a 5x5 key square.

Rules:
- Letters I/J are combined
- Plaintext split into digraphs
- Insert 'X' when a pair has repeating letters
- If odd length, append 'X'
- Encryption uses rows/columns shifting

Functions:
- playfair_encrypt(text, key)
- playfair_decrypt(text, key)
"""

import string


def build_key_square(key: str):
    """
    Build a 5x5 Playfair key square from a key string.
    I and J are merged.
    """
    key = key.upper().replace("J", "I")
    alphabet = "ABCDEFGHIKLMNOPQRSTUVWXYZ"  # no J
    used = set()
    square_list = []

    # Add key letters
    for ch in key:
        if ch.isalpha() and ch not in used:
            used.add(ch)
            square_list.append(ch)

    # Add remaining alphabet letters
    for ch in alphabet:
        if ch not in used:
            used.add(ch)
            square_list.append(ch)

    # Make into 5x5 matrix
    square = [square_list[i:i+5] for i in range(0, 25, 5)]
    return square


def find_position(square, letter):
    """Find row and column of a letter in the square."""
    for r in range(5):
        for c in range(5):
            if square[r][c] == letter:
                return r, c
    return None


def prepare_text(text: str):
    """
    Clean text and split into digraphs.
    Insert 'X' between repeated letters.
    Append 'X' if odd length.
    """
    text = text.upper().replace("J", "I")
    cleaned = [c for c in text if c.isalpha()]

    digraphs = []
    i = 0
    while i < len(cleaned):
        a = cleaned[i]
        if i + 1 < len(cleaned):
            b = cleaned[i + 1]
            if a == b:
                digraphs.append(a + "X")  # split duplicates
                i += 1
            else:
                digraphs.append(a + b)
                i += 2
        else:
            digraphs.append(a + "X")  # pad odd
            i += 1

    return digraphs


def playfair_encrypt(text: str, key: str) -> str:
    square = build_key_square(key)
    digraphs = prepare_text(text)

    encrypted = []

    for pair in digraphs:
        a, b = pair[0], pair[1]
        r1, c1 = find_position(square, a)
        r2, c2 = find_position(square, b)

        if r1 == r2:  # same row → shift right
            encrypted.append(square[r1][(c1 + 1) % 5] +
                             square[r2][(c2 + 1) % 5])

        elif c1 == c2:  # same column → shift down
            encrypted.append(square[(r1 + 1) % 5][c1] +
                             square[(r2 + 1) % 5][c2])

        else:  # rectangle → swap columns
            encrypted.append(square[r1][c2] + square[r2][c1])

    return "".join(encrypted)


def playfair_decrypt(text: str, key: str) -> str:
    square = build_key_square(key)
    digraphs = [text[i:i+2] for i in range(0, len(text), 2)]

    decrypted = []

    for pair in digraphs:
        a, b = pair[0], pair[1]
        r1, c1 = find_position(square, a)
        r2, c2 = find_position(square, b)

        if r1 == r2:  # same row → shift left
            decrypted.append(square[r1][(c1 - 1) % 5] +
                             square[r2][(c2 - 1) % 5])

        elif c1 == c2:  # same column → shift up
            decrypted.append(square[(r1 - 1) % 5][c1] +
                             square[(r2 - 1) % 5][c2])

        else:  # rectangle → swap columns
            decrypted.append(square[r1][c2] + square[r2][c1])

    return "".join(decrypted)
