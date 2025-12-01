"""
Rail Fence Cipher (Zig-Zag Transposition)
-----------------------------------------

Example with 3 rails:

H . . . O . . . R . .
. E . L . W . L . D .
. . L . . . O . . . !

Encrypt: read rows → "HO R ELWL D L O !"
Decrypt: rebuild zig-zag pattern.

Supports:
- Encryption
- Decryption
"""

def railfence_encrypt(text: str, rails: int) -> str:
    if rails <= 1:
        return text

    # Prepare rails (list of lists)
    fence = [[] for _ in range(rails)]
    rail = 0
    direction = 1  # +1 going down, -1 going up

    for char in text:
        fence[rail].append(char)
        rail += direction

        if rail == 0 or rail == rails - 1:
            direction *= -1  # change direction

    # Read the zig-zag rows
    return "".join("".join(row) for row in fence)


def railfence_decrypt(cipher: str, rails: int) -> str:
    if rails <= 1:
        return cipher

    # Create empty zig-zag pattern
    pattern = [["" for _ in cipher] for _ in range(rails)]

    rail = 0
    direction = 1

    # Mark the zig-zag positions with "*"
    for i in range(len(cipher)):
        pattern[rail][i] = "*"
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction *= -1

    # Fill the "*" positions with ciphertext characters
    index = 0
    for r in range(rails):
        for c in range(len(cipher)):
            if pattern[r][c] == "*" and index < len(cipher):
                pattern[r][c] = cipher[index]
                index += 1

    # Read plaintext by re-walking the zig-zag
    result = []
    rail = 0
    direction = 1

    for i in range(len(cipher)):
        result.append(pattern[rail][i])
        rail += direction
        if rail == 0 or rail == rails - 1:
            direction *= -1

    return "".join(result)
