"""
Vigenere Cipher
----------------
A classical polyalphabetic substitution cipher.

Features:
- Automatic key repetition
- Ignores non-alphabet characters (but preserves them)
- Case-insensitive input, uppercase output for consistency
"""

import string

ALPHABET = string.ascii_uppercase
LETTER_TO_INDEX = {ch: i for i, ch in enumerate(ALPHABET)}
INDEX_TO_LETTER = {i: ch for i, ch in enumerate(ALPHABET)}


def _clean_key(key: str) -> str:
    """Return uppercase key with letters only."""
    return "".join(ch for ch in key.upper() if ch.isalpha())


def vigenere_encrypt(plaintext: str, key: str) -> str:
    """
    Encrypt plaintext using Vigenere cipher.
    E(x) = (p + k) mod 26
    """
    key = _clean_key(key)
    if not key:
        raise ValueError("Key must contain at least one letter.")

    plaintext = plaintext.upper()
    encrypted = []
    key_index = 0

    for char in plaintext:
        if char.isalpha():
            p = LETTER_TO_INDEX[char]
            k = LETTER_TO_INDEX[key[key_index % len(key)]]
            c = (p + k) % 26
            encrypted.append(INDEX_TO_LETTER[c])
            key_index += 1
        else:
            encrypted.append(char)

    return "".join(encrypted)


def vigenere_decrypt(ciphertext: str, key: str) -> str:
    """
    Decrypt ciphertext using Vigenere cipher.
    D(x) = (c - k) mod 26
    """
    key = _clean_key(key)
    if not key:
        raise ValueError("Key must contain at least one letter.")

    ciphertext = ciphertext.upper()
    decrypted = []
    key_index = 0

    for char in ciphertext:
        if char.isalpha():
            c = LETTER_TO_INDEX[char]
            k = LETTER_TO_INDEX[key[key_index % len(key)]]
            p = (c - k) % 26
            decrypted.append(INDEX_TO_LETTER[p])
            key_index += 1
        else:
            decrypted.append(char)

    return "".join(decrypted)
# ------------------------------------------------------------
# VIGENERE AUTO-DETECT & CRACKING TOOLS
# ------------------------------------------------------------

import re
from collections import Counter
from math import gcd

def index_of_coincidence(text: str) -> float:
    """Compute index of coincidence for English text."""
    text = "".join(ch for ch in text.upper() if ch.isalpha())
    N = len(text)
    if N < 2:
        return 0.0
    freqs = Counter(text)
    return sum(f * (f - 1) for f in freqs.values()) / (N * (N - 1))


def friedman_guess_length(text: str) -> int:
    """Estimate key length using Friedman test."""
    IC = index_of_coincidence(text)
    if IC == 0:
        return 1
    # Expected IC for English ≈ 0.0667, random ≈ 0.0385
    K = 0.027
    R = 0.0385
    N = len(text)
    return max(1, round((K * N) / ((IC - R) * (N - 1) + K)))


def kasiski_guess_length(text: str, min_len=3, max_len=8):
    """Use Kasiski examination to guess key length."""
    text = text.upper()
    spacings = []

    for size in range(min_len, max_len + 1):
        seq_positions = {}
        for i in range(len(text) - size):
            seq = text[i:i+size]
            if not seq.isalpha():
                continue
            if seq in seq_positions:
                spacings.append(i - seq_positions[seq])
            seq_positions[seq] = i

    if not spacings:
        return []

    # Return common GCDs of spacings
    gcds = []
    for s in spacings:
        for t in spacings:
            g = gcd(s, t)
            if 2 <= g <= 20:
                gcds.append(g)

    freq = Counter(gcds)
    return [k for k, _ in freq.most_common(3)]


def guess_key_length(text: str):
    """Combine Friedman and Kasiski into a final key length estimate list."""
    fried = friedman_guess_length(text)
    kas = kasiski_guess_length(text)
    guesses = []

    if fried not in guesses:
        guesses.append(fried)
    for k in kas:
        if k not in guesses:
            guesses.append(k)

    # Try nearby lengths too
    if fried + 1 not in guesses:
        guesses.append(fried + 1)
    if fried - 1 > 0 and fried - 1 not in guesses:
        guesses.append(fried - 1)

    return [g for g in guesses if 1 <= g <= 20]



def break_vigenere(ciphertext: str, max_attempts=6):
    """
    Attempts to break a Vigenere cipher using estimated key lengths
    and frequency analysis (like solving multiple Caesar shifts).
    """
    clean = "".join(ch for ch in ciphertext.upper() if ch.isalpha())
    if not clean:
        return []

    key_lengths = guess_key_length(clean)
    key_lengths = key_lengths[:max_attempts]

    possible_results = []

    for klen in key_lengths:
        key = ""
        for i in range(klen):
            segment = clean[i::klen]

            # Try all Caesar shifts, pick the most English-looking
            best_shift = 0
            best_score = -1

            for shift in range(26):
                decrypted = "".join(
                    INDEX_TO_LETTER[(LETTER_TO_INDEX[ch] - shift) % 26]
                    for ch in segment
                )
                score = englishness_score(decrypted)
                if score > best_score:
                    best_score = score
                    best_shift = shift

            key += INDEX_TO_LETTER[best_shift]

        plaintext = vigenere_decrypt(ciphertext, key)
        total_score = englishness_score(plaintext)

        possible_results.append((key, plaintext, total_score))

    return sorted(possible_results, key=lambda x: x[2], reverse=True)


def englishness_score(text: str) -> float:
    """Basic English-likeness scoring used for key guess refinement."""
    text = text.lower()
    letters = sum(c.isalpha() for c in text)
    spaces = text.count(" ")
    if len(text) == 0:
        return 0
    return (letters / len(text)) + (spaces / len(text))
