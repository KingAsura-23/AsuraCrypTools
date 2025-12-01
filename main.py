import os
from ciphers.caesar import caesar_encrypt, caesar_decrypt
from ciphers.affine import affineEncrypt, affineDecrypt
from ciphers.des_tool import desEncrypt, desDecrypt
from ciphers.aes_tool import aesEncrypt, aesDecrypt
from ciphers.vigenere import vigenere_encrypt, vigenere_decrypt
from ciphers.rot47 import rot47_encrypt, rot47_decrypt
from ciphers.xor import xor_single_byte, xor_repeating_key, xor_hex_string, xor_repeating_hex
from ciphers.encoding import (
    b64_encode, b64_decode,
    hex_encode, hex_decode,
    url_encode, url_decode,
    rot13,
    ascii_to_hex, hex_to_ascii,
    ascii_to_bin, bin_to_ascii
)
from ciphers.atbash import atbash_encrypt, atbash_decrypt
from ciphers.railfence import railfence_encrypt, railfence_decrypt
from ciphers.playfair import playfair_encrypt, playfair_decrypt
from ciphers.hill import hill_encrypt, hill_decrypt, key_from_string

from english_words import get_english_words_set
from collections import Counter
from math import gcd
import binascii
import base64
import re
import string


# ----------------------------------------------------------------
# English dictionary setup
# ----------------------------------------------------------------

try:
    # Try full dictionary
    english_words_set = get_english_words_set(["web2"], lower=True)
    print("[Asura] Full English dictionary loaded ✅")
except Exception:
    # Fallback mini dictionary
    print("[Asura] Using fallback mini dictionary ⚙️")
    english_words_set = set(
        """
        the and you that was for with have this from are not they but had what when can
        all there were been one his her him out who said into more some would time which
        like than its about then so them will my no if me as an at or by do up your she
        we their on to of in is it be a i
        was were been has have had do did does will shall may might must should could
        would
        there where hereupon legrand arose grave stately air brought beetle hello world
        secret attack asura upon while before after between around through during over
        under against within without toward inside outside near far above below along
        across this those these that each every many few most several any none both
        either neither
        """.split()
    )

COMMON_KEYS = [
    "ASURA123",
    "12345678",
    "PASSWORD",
    "ADMIN123",
    "SECURITY",
    "QWERTY12",
    "ASURA999",
    "HELLO123",
    "KEY12345",
]

COMMON_PASSWORDS = [
    "THE", "AND", "WITH", "AIR", "GRAVE", "AROSE", "ME", "BEETLE",
    "STATELY", "BROUGHT", "HEREUPON", "LEGRAND", "UPON",
    "ASURA", "SECRET", "ATTACK",
    "asura", "admin", "1234", "password", "crypto", "security", "asura123",
]

COMMON_WORDS = set(
    """
    the and you that was for with have this from are not they but had what when can
    all there were been one his her him out who said into more some would time which
    like than its about then so them will my no if me as an at or by do up your she
    we their on to of in is it be a i
    hereupon legrand arose grave stately air brought beetle hello world secret attack
    was were been has have had do did does will shall may might must should could would
    there where while before after around through during over under against within
    without toward inside outside near far above below along across
    """.split()
)


def readability_score(text: str) -> int:
    """
    Heuristic score (0–100) of how 'English-like' the text looks,
    based on dictionary coverage and letter/space/vowel statistics.
    """
    t = text.lower()
    if len(t) < 10:
        return 0

    words = re.findall(r"[a-z']+", t)
    if not words:
        return 0

    hits = sum(1 for w in words if w in english_words_set or w in COMMON_WORDS)
    coverage = hits / len(words)
    if coverage < 0.05:
        return int(coverage * 40)

    letters = sum(c.isalpha() for c in t)
    vowels = sum(c in "aeiou" for c in t)
    spaces = t.count(" ")

    if letters == 0:
        return 0

    vowel_ratio = vowels / letters
    space_ratio = spaces / len(t)

    english_freq = {
        "E": 12.7,
        "T": 9.1,
        "A": 8.2,
        "O": 7.5,
        "I": 7.0,
        "N": 6.7,
        "S": 6.3,
        "H": 6.1,
        "R": 6.0,
        "D": 4.3,
        "L": 4.0,
        "C": 2.8,
        "U": 2.8,
        "M": 2.4,
        "W": 2.4,
        "F": 2.2,
        "G": 2.0,
        "Y": 2.0,
        "P": 1.9,
        "B": 1.5,
        "V": 1.0,
        "K": 0.8,
        "X": 0.2,
        "Q": 0.1,
        "J": 0.1,
        "Z": 0.1,
    }

    freq = Counter(c.upper() for c in t if c.isalpha())
    total = sum(freq.values()) or 1
    diff = sum(
        abs((freq.get(l, 0) / total * 100) - english_freq[l]) for l in english_freq
    )
    freq_score = max(0, 100 - diff / 2)

    score = (
        coverage * 100 * 0.8
        + freq_score * 0.15
        + (1 - abs(vowel_ratio - 0.38)) * 30
        + (1 - abs(space_ratio - 0.18)) * 25
    )
    score = min(score, 95)
    return int(max(0, score))


def detect_format(ciphertext: str) -> str:
    """
    Improved format detection:
    - HEX: even-length, only hex chars
    - BASE64: must be length multiple of 4 AND contain base64 charset
    - otherwise: text
    """
    c = ciphertext.strip()

    # HEX detection
    if re.fullmatch(r"[A-Fa-f0-9]+", c) and len(c) % 2 == 0:
        return "hex"

    # BASE64 detection (must be multiple of 4)
    if len(c) % 4 == 0 and re.fullmatch(r"[A-Za-z0-9+/]+=*", c):
        return "base64"

    return "text"


def analyze_plaintext(text: str, algo: str = "") -> tuple[int, str]:
    """
    Returns (score, reason).
    - Special rules for short text (<= 7 chars)
    - Suppress false positives from Affine/Caesar/Vigenere
    - Boost expected simple ciphers (Atbash, ROT47)
    """
    if not text:
        return 0, "Empty output"

    length = len(text)
    printable = sum(32 <= ord(c) < 127 for c in text) / length
    words = re.findall(r"[A-Za-z]{2,}", text)
    english_hits = sum(
        1 for w in words if w.lower() in english_words_set or w.lower() in COMMON_WORDS
    )

    # ------------------------------------------------------------
    # EXPECTED transformations (Atbash, ROT47)
    # ------------------------------------------------------------
    if algo in {"Atbash", "ROT47"}:
        if english_hits > 0:
            return 90, "expected cipher: strong English word"
        if printable > 0.9:
            return 70, "expected cipher: readable text"
        return 20, "expected cipher but weak result"

    # ------------------------------------------------------------
    # SHORT-TEXT HANDLING
    # ------------------------------------------------------------
    if length <= 7:

        # Suppress noisy classical ciphers
        if algo in {"Affine", "Caesar", "Vigenere"}:
            if english_hits > 0:
                return 40, "suppressed: short-text false English hit"
            if printable > 0.9:
                return 20, "suppressed: short readable"
            return 0, "too short to evaluate"

        # For other ciphers (normal scoring fallback)
        if english_hits > 0:
            longest = max(len(w) for w in words)
            if longest >= 4:
                return 85, "short strong English word"
            else:
                return 50, "weak short English match"

        if printable > 0.9:
            return 25, "short readable text"

        return 0, "too short to evaluate"

    # ------------------------------------------------------------
    # NORMAL TEXT (>= 8 chars) — Use full scoring
    # ------------------------------------------------------------
    score = readability_score(text)
    reason_parts = [f"{printable*100:.0f}% printable"]

    if english_hits > 0:
        reason_parts.append(f"{english_hits} common words")
    else:
        reason_parts.append("no common words")

    return score, ", ".join(reason_parts)

def run_full_bruteforce(ciphertext: str, filename: str = "bruteforce_results.txt") -> str:
    """
    Runs a wide brute-force over many ciphers and writes ALL attempts
    to a text file, including score and reason.

    Returns the full path to the file.
    """
    filepath = os.path.join(os.getcwd(), filename)

    with open(filepath, "w", encoding="utf-8") as f:
        f.write("AsuraCryptoTool Brute Force Output\n")
        f.write("=================================\n")
        f.write(f"Ciphertext: {ciphertext}\n\n")

        # --- Caesar ---
        f.write("[+] CAESAR\n")
        for shift in range(26):
            attempt = caesar_decrypt(ciphertext, shift)
            score, reason = analyze_plaintext(attempt, algo="Caesar")
            f.write(f"[Caesar shift={shift:2}] score={score:3} | {reason} | {attempt}\n")
        f.write("\n")

        # --- Affine ---
        f.write("[+] AFFINE\n")
        coprimes = [a for a in range(1, 26) if gcd(a, 26) == 1]
        for a in coprimes:
            for b in range(26):
                try:
                    attempt = affineDecrypt(ciphertext, a, b)
                    score, reason = analyze_plaintext(attempt, algo="Affine")
                    f.write(
                        f"[Affine a={a:2}, b={b:2}] score={score:3} | {reason} | {attempt}\n"
                    )
                except Exception:
                    continue
        f.write("\n")

        # --- Atbash ---
        f.write("[+] ATBASH\n")
        attempt = atbash_decrypt(ciphertext)
        score, reason = analyze_plaintext(attempt, algo="Atbash")
        f.write(f"[Atbash] score={score:3} | {reason} | {attempt}\n\n")

        # --- ROT47 ---
        f.write("[+] ROT47\n")
        attempt = rot47_decrypt(ciphertext)
        score, reason = analyze_plaintext(attempt, algo="ROT47")
        f.write(f"[ROT47] score={score:3} | {reason} | {attempt}\n\n")

        # --- Rail Fence (2–10 rails) ---
        f.write("[+] RAIL FENCE\n")
        for rails in range(2, 11):
            try:
                attempt = railfence_decrypt(ciphertext, rails)
                score, reason = analyze_plaintext(attempt, algo="RailFence")
                f.write(
                    f"[RailFence rails={rails:2}] score={score:3} | {reason} | {attempt}\n"
                )
            except Exception:
                continue
        f.write("\n")

        # --- Encoding guesses ---
        f.write("[+] ENCODING GUESSES\n")
        # Hex → text
        try:
            decoded = bytes.fromhex(ciphertext).decode(errors="ignore")
            score, reason = analyze_plaintext(decoded, algo="Encoding")
            f.write(f"[Hex->Text] score={score:3} | {reason} | {decoded}\n")
        except Exception:
            pass

        # Base64 → text
        try:
            decoded = base64.b64decode(ciphertext.encode()).decode(errors="ignore")
            score, reason = analyze_plaintext(decoded, algo="Encoding")
            f.write(f"[Base64->Text] score={score:3} | {reason} | {decoded}\n")
        except Exception:
            pass

        # URL decode
        try:
            decoded = url_decode(ciphertext)
            score, reason = analyze_plaintext(decoded, algo="Encoding")
            f.write(f"[URL-decode] score={score:3} | {reason} | {decoded}\n")
        except Exception:
            pass

        # ROT13
        try:
            decoded = rot13(ciphertext)
            score, reason = analyze_plaintext(decoded, algo="Encoding")
            f.write(f"[ROT13] score={score:3} | {reason} | {decoded}\n")
        except Exception:
            pass

        # Binary → ASCII
        if re.fullmatch(r"[01 ]+", ciphertext.strip()):
            try:
                decoded = bin_to_ascii(ciphertext.strip())
                score, reason = analyze_plaintext(decoded, algo="Encoding")
                f.write(f"[Bin->ASCII] score={score:3} | {reason} | {decoded}\n")
            except Exception:
                pass
        f.write("\n")

        # --- XOR single-byte (0–255) ---
        # Only makes sense if ciphertext is hex
        if re.fullmatch(r"[A-Fa-f0-9]+", ciphertext) and len(ciphertext) % 2 == 0:
            f.write("[+] XOR SINGLE-BYTE (0–255) ON HEX\n")
            try:
                data = bytes.fromhex(ciphertext)
                for key in range(256):
                    out = xor_single_byte(data, key)
                    attempt = out.decode(errors="ignore")
                    score, reason = analyze_plaintext(attempt, algo="XOR")
                    f.write(
                        f"[XOR key=0x{key:02X}] score={score:3} | {reason} | {attempt}\n"
                    )
            except Exception:
                pass

    return filepath

def try_auto_decrypt(ciphertext: str) -> None:
    print("\n🧠 Asura Smart Detect Mode 🔍")
    print("-------------------------------------------")
    print("1. Filtered results only (recommended)")
    print("2. Show all possible results (raw output)")
    mode = input("Choose mode (1/2): ").strip()

    export_choice = input("Save full brute-force attempts to file? (Y/N): ").strip().lower()
    do_export = export_choice == "y"


    results: list[tuple[str, str, str, int, str]] = []
    ctype = detect_format(ciphertext)
    print(f"\nDetected format → {ctype.upper()}")

    # --- Caesar ---
    for shift in range(26):
        attempt = caesar_decrypt(ciphertext, shift)
        score, reason = analyze_plaintext(attempt, algo="Caesar")
        if mode == "2" or score > 40:
            results.append(("Caesar", f"shift={shift}", attempt, score, reason))

    # --- Affine ---
    coprimes = [a for a in range(1, 26) if gcd(a, 26) == 1]
    for a in coprimes:
        for b in range(26):
            try:
                attempt = affineDecrypt(ciphertext, a, b)
                score, reason = analyze_plaintext(attempt, algo="Affine")
                if mode == "2" or score > 40:
                    results.append(("Affine", f"a={a}, b={b}", attempt, score, reason))
            except:
                pass

    # --- Atbash ---
    attempt = atbash_decrypt(ciphertext)
    score, reason = analyze_plaintext(attempt, algo="Atbash")
    if mode == "2" or score > 40:
        results.append(("Atbash", "-", attempt, score, reason))

    # --- ROT47 ---
    attempt = rot47_decrypt(ciphertext)
    score, reason = analyze_plaintext(attempt, algo="ROT47")
    if mode == "2" or score > 40:
        results.append(("ROT47", "-", attempt, score, reason))

    # --- Rail Fence (rails 2 to 6) ---
    for rails in range(2, 7):
        try:
            attempt = railfence_decrypt(ciphertext, rails)
            score, reason = analyze_plaintext(attempt, algo="RailFence")
            if mode == "2" or score > 40:
                results.append(("RailFence", f"rails={rails}", attempt, score, reason))
        except:
            pass

    # --- HEX ---
    if ctype == "hex":
        try:
            decoded = bytes.fromhex(ciphertext).decode(errors="ignore")
            score, reason = analyze_plaintext(decoded, algo="Encoding")
            if mode == "2" or score > 40:
                results.append(("Hex->Text", "-", decoded, score, reason))
        except:
            pass

    # --- BASE64 ---
    if ctype == "base64":
        try:
            decoded = base64.b64decode(ciphertext.encode()).decode(errors="ignore")
            score, reason = analyze_plaintext(decoded, algo="Encoding")
            if mode == "2" or score > 40:
                results.append(("Base64->Text", "-", decoded, score, reason))
        except:
            pass

    # --- URL ---
    if "%" in ciphertext or "+" in ciphertext:
        try:
            decoded = url_decode(ciphertext)
            score, reason = analyze_plaintext(decoded, algo="Encoding")
            if mode == "2" or score > 40:
                results.append(("URL-decode", "-", decoded, score, reason))
        except:
            pass

    # --- ROT13 ---
    try:
        decoded = rot13(ciphertext)
        score, reason = analyze_plaintext(decoded, algo="Encoding")
        if mode == "2" or score > 40:
            results.append(("ROT13", "-", decoded, score, reason))
    except:
        pass

    # --- Binary -> ASCII ---
    if re.fullmatch(r"[01 ]+", ciphertext.strip()):
        try:
            decoded = bin_to_ascii(ciphertext.strip())
            score, reason = analyze_plaintext(decoded, algo="Encoding")
            if mode == "2" or score > 40:
                results.append(("Bin->ASCII", "-", decoded, score, reason))
        except:
            pass

    # --- DES ---
    if ctype == "hex":
        for key in COMMON_KEYS:
            try:
                attempt = desDecrypt(ciphertext, key)
                score, reason = analyze_plaintext(attempt, algo="DES")
                if mode == "2" or score > 40:
                    results.append(("DES", f"key='{key}'", attempt, score, reason))
            except:
                pass

    # --- AES ---
    if ctype == "base64":
        for password in COMMON_PASSWORDS:
            try:
                attempt = aesDecrypt(ciphertext, password)
                score, reason = analyze_plaintext(attempt, algo="AES")
                if mode == "2" or score > 40:
                    results.append(("AES", f"password='{password}'", attempt, score, reason))
            except:
                pass

    # --- Vigenere --- (if break_vigenere exists)
    try:
        from ciphers.vigenere import break_vigenere

        vigi_results = break_vigenere(ciphertext)
        for key, plain, vscore in vigi_results:
            score, reason = analyze_plaintext(plain, algo="Vigenere")
            combined_score = min(int(vscore * 100), score)
            if mode == "2" or combined_score > 40:
                results.append(("Vigenere", f"key='{key}'", plain, combined_score, reason))
    except:
        pass

    # --- XOR brute-force ---
    if ctype == "hex":
        try:
            data = bytes.fromhex(ciphertext)
            for key in range(256):
                out = xor_single_byte(data, key)
                attempt = out.decode(errors="ignore")
                score, reason = analyze_plaintext(attempt, algo="XOR")
                if mode == "2" or score > 55:
                    results.append(("XOR-1B", f"key=0x{key:02X}", attempt, score, reason))
        except:
            pass

    # --- Ranking ---
    if not results:
        print("\n⚠️ No readable plaintext detected.")
        return

    results.sort(key=lambda x: x[3], reverse=True)
    top = results[0]

    print("\n🔎 Results (sorted by confidence):")
    for algo, keyinfo, text, score, reason in results[:10]:
        star = "⭐" if (algo, keyinfo, text, score, reason) == top else " "
        print(f"{star} {algo:<10} | {keyinfo:<20} | Confidence: {score:>3}% | {text[:80]}")
        print(f"    ↳ {reason}")

    algo, keyinfo, text, score, reason = top
    print("\n🏆 Most likely cipher:")
    print(f"   → {algo} ({keyinfo}) with confidence {score}%")
    print(f"   → {text}")
    print(f"   Reason: {reason}")

    if do_export:
        path = run_full_bruteforce(ciphertext, "bruteforce_results.txt")
        print(f"\n💾 Full brute-force attempts written to: {path}")


def main() -> None:
    while True:
        print("\nAsura Encryption and Decryption tools")
        print("-------------------------------------------")
        print("1. Caesar Cipher")
        print("2. Affine Cipher")
        print("3. DES")
        print("4. AES")
        print("5. Vigenere")
        print("6. 🔍 Smart Detect (Auto-Decrypt)")
        print("7. ROT47")
        print("8. XOR Cipher Suite")
        print("9. Encoding / Decoding Suite")
        print("A. Atbash")
        print("B. Rail Fence")
        print("C. Playfair")
        print("D. Hill Cipher (2x2)")
        print("0. Exit")

        choice = input("Choose an option: ").strip().upper()

        # CAESAR
        if choice == "1":
            print("Asura Caesar Cipher")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")
            sub = input("Choose an option (1/2/9): ").strip()

            if sub == "1":
                p_text = input("Enter message to encrypt: ")
                shift = int(input("Enter your shift value: "))
                result = caesar_encrypt(p_text, shift)
                print(f"\n🔒 Encrypted Message: {result}")
            elif sub == "2":
                p_text = input("Enter message to decrypt: ")
                shift = int(input("Enter your shift value: "))
                result = caesar_decrypt(p_text, shift)
                print(f"\n🔓 Decrypted Message: {result}")

        # AFFINE
        elif choice == "2":
            print("Asura Affine Cipher")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")
            sub = input("Choose an option (1/2/9): ").strip()

            if sub in {"1", "2"}:
                a = int(input("Enter 'a' value (must be coprime with 26): "))
                b = int(input("Enter 'b' value: "))

                if sub == "1":
                    p_text = input("Enter message to encrypt: ")
                    result = affineEncrypt(p_text, a, b)
                    print(f"\n🔒 Encrypted Message: {result}")
                else:
                    c_text = input("Enter message to decrypt: ")
                    result = affineDecrypt(c_text, a, b)
                    print(f"\n🔓 Decrypted Message: {result}")

        # DES
        elif choice == "3":
            print("Asura DES")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")
            sub = input("Choose an option (1/2/9): ").strip()

            key = input("Enter 8-character key (Example 'ASURA123'): ")
            if len(key) != 8:
                print("Key must be exactly 8 characters long.")
            else:
                if sub == "1":
                    message = input("Enter your message to encrypt: ")
                    encrypted = desEncrypt(message, key)
                    print(f"\n🔒 Encrypted (hex): {encrypted}")
                elif sub == "2":
                    cipher = input("Enter your hex ciphertext to decrypt: ")
                    decrypted = desDecrypt(cipher, key)
                    print(f"\n🔓 Decrypted Message: {decrypted}")

        # AES
        elif choice == "4":
            print("Asura AES")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")
            sub = input("Choose an option (1/2/9): ").strip()
            password = input("Enter your password: ")

            if sub == "1":
                message = input("Enter your message to encrypt: ")
                encrypted = aesEncrypt(message, password)
                print(f"\n🔒 Encrypted (base64): {encrypted}")
            elif sub == "2":
                ciphertext = input("Enter your base64 ciphertext to decrypt: ")
                decrypted = aesDecrypt(ciphertext, password)
                print(f"\n🔓 Decrypted Message: {decrypted}")

        # VIGENERE
        elif choice == "5":
            print("Asura Vigenere Cipher")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")

            sub = input("Choose an option (1/2/9): ").strip()

            if sub in {"1", "2"}:
                key = input("Enter the Vigenere key: ")
                text = input("Enter message: ")

                if sub == "1":
                    result = vigenere_encrypt(text, key)
                    print(f"\n🔒 Encrypted Message: {result}")
                else:
                    result = vigenere_decrypt(text, key)
                    print(f"\n🔓 Decrypted Message: {result}")

        # SMART DETECT
        elif choice == "6":
            print("\nAsura Smart Detect Mode 🔍")
            print("-------------------------------------------")
            ciphertext = input("Enter ciphertext to analyze: ")
            try_auto_decrypt(ciphertext)

        # ROT47
        elif choice == "7":
            print("Asura ROT-47 Cipher")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")

            sub = input("Choose an option (1/2/9): ").strip()

            if sub == "1":
                text = input("Enter message to encrypt: ")
                result = rot47_encrypt(text)
                print(f"\n🔒 Encrypted (ROT47): {result}")

            elif sub == "2":
                text = input("Enter message to decrypt: ")
                result = rot47_decrypt(text)
                print(f"\n🔓 Decrypted (ROT47): {result}")

        # XOR SUITE
        elif choice == "8":
            print("Asura XOR Cipher Suite")
            print("-------------------------------------------")
            print("1. Single-byte XOR (text)")
            print("2. Single-byte XOR (hex)")
            print("3. Repeating-key XOR (text)")
            print("4. Repeating-key XOR (hex)")
            print("9. Back")

            sub = input("Choose an option: ").strip()

            if sub == "1":
                text = input("Enter text: ").encode()
                key = int(input("Enter key (0-255): "))
                output = xor_single_byte(text, key)
                print(f"\n🔒 XOR Output (bytes): {output}")
                print(f"🔑 XOR Output (hex)  : {output.hex()}")

            elif sub == "2":
                hex_string = input("Enter hex string: ")
                key = int(input("Enter key (0-255): "))
                output = xor_hex_string(hex_string, key)
                print(f"\n🔒 XOR Output (hex): {output}")

            elif sub == "3":
                text = input("Enter text: ").encode()
                key = input("Enter key string: ").encode()
                output = xor_repeating_key(text, key)
                print(f"\n🔒 XOR Output (bytes): {output}")
                print(f"🔑 XOR Output (hex)  : {output.hex()}")

            elif sub == "4":
                hex_string = input("Enter hex string: ")
                key_string = input("Enter key string: ")
                output = xor_repeating_hex(hex_string, key_string)
                print(f"\n🔒 XOR Output (hex): {output}")

        # ENCODING SUITE
        elif choice == "9":
            print("Asura Encoding / Decoding Suite")
            print("-------------------------------------------")
            print("1. Base64 Encode")
            print("2. Base64 Decode")
            print("3. Hex Encode")
            print("4. Hex Decode")
            print("5. URL Encode")
            print("6. URL Decode")
            print("7. ROT13")
            print("8. ASCII → Hex")
            print("9. Hex → ASCII")
            print("10. ASCII → Binary")
            print("11. Binary → ASCII")
            print("0. Back")

            sub = input("Choose an option: ").strip()

            if sub == "1":
                t = input("Enter text: ")
                print("Output:", b64_encode(t))

            elif sub == "2":
                t = input("Enter Base64: ")
                print("Output:", b64_decode(t))

            elif sub == "3":
                t = input("Enter text: ")
                print("Output:", hex_encode(t))

            elif sub == "4":
                t = input("Enter hex: ")
                print("Output:", hex_decode(t))

            elif sub == "5":
                t = input("Enter text: ")
                print("Output:", url_encode(t))

            elif sub == "6":
                t = input("Enter URL-encoded text: ")
                print("Output:", url_decode(t))

            elif sub == "7":
                t = input("Enter text: ")
                print("Output:", rot13(t))

            elif sub == "8":
                t = input("Enter text: ")
                print("Output:", ascii_to_hex(t))

            elif sub == "9":
                t = input("Enter hex: ")
                print("Output:", hex_to_ascii(t))

            elif sub == "10":
                t = input("Enter text: ")
                print("Output:", ascii_to_bin(t))

            elif sub == "11":
                t = input("Enter binary (8-bit groups): ")
                print("Output:", bin_to_ascii(t))

        # ATBASH
        elif choice == "A" or "a":
            print("Asura Atbash Cipher")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")

            sub = input("Choose an option: ").strip()

            if sub == "1":
                text = input("Enter message: ")
                result = atbash_encrypt(text)
                print(f"\n🔒 Encrypted (Atbash): {result}")

            elif sub == "2":
                text = input("Enter message: ")
                result = atbash_decrypt(text)
                print(f"\n🔓 Decrypted (Atbash): {result}")

        # RAIL FENCE
        elif choice == "B" or "b":
            print("Asura Rail Fence Cipher (Zig-Zag)")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")

            sub = input("Choose an option: ").strip()

            if sub == "1":
                text = input("Enter text: ")
                rails = int(input("Enter number of rails: "))
                result = railfence_encrypt(text, rails)
                print(f"\n🔒 Encrypted (Rail Fence): {result}")

            elif sub == "2":
                cipher = input("Enter ciphertext: ")
                rails = int(input("Enter number of rails: "))
                result = railfence_decrypt(cipher, rails)
                print(f"\n🔓 Decrypted (Rail Fence): {result}")

        # PLAYFAIR
        elif choice == "C" or "c":
            print("Asura Playfair Cipher")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")

            sub = input("Choose an option: ").strip()

            if sub == "1":
                text = input("Enter plaintext: ")
                key = input("Enter key: ")
                result = playfair_encrypt(text, key)
                print(f"\n🔒 Encrypted (Playfair): {result}")

            elif sub == "2":
                cipher = input("Enter ciphertext: ")
                key = input("Enter key: ")
                result = playfair_decrypt(cipher, key)
                print(f"\n🔓 Decrypted (Playfair): {result}")

        # HILL
        elif choice == "D" or "d":
            print("Asura Hill Cipher (2x2)")
            print("-------------------------------------------")
            print("1. Encrypt")
            print("2. Decrypt")
            print("9. Back")

            sub = input("Choose an option (1/2/9): ").strip()

            if sub in {"1", "2"}:
                print("\nEnter the key matrix as 4 letters (A=0 ... Z=25)")
                print("Example: ASURA → ASUR → matrix: [[0,18],[20,17]]")

                key_str = input("Enter key string: ")
                try:
                    key_matrix = key_from_string(key_str)
                except Exception as e:
                    print("Error:", e)
                    continue

                text = input("Enter text: ")

                if sub == "1":
                    result = hill_encrypt(text, key_matrix)
                    print(f"\n🔒 Encrypted (Hill): {result}")
                else:
                    try:
                        result = hill_decrypt(text, key_matrix)
                        print(f"\n🔓 Decrypted (Hill): {result}")
                    except Exception as e:
                        print("Error:", e)

        # EXIT
        elif choice == "0":
            print("Goodbye from Asura!")
            break

        else:
            print("Invalid choice!")


if __name__ == "__main__":
    main()
