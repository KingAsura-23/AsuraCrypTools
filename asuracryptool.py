"""
Legacy CLI wrapper: simple menu for Caesar, Affine, DES, AES.

This version reuses the ciphers package instead of re-implementing
each algorithm inline.
"""

from ciphers.caesar import ceasarCipherEncrypt, ceaserCipherDecrypt
from ciphers.affine import affineEncrypt, affineDecrypt
from ciphers.des_tool import desEncrypt, desDecrypt
from ciphers.aes_tool import aesEncrypt, aesDecrypt


def main() -> None:
    print("Asura Encryption and Decryption tools")
    print("-------------------------------------------")
    print("1. Caesar Cipher")
    print("2. Affine Cipher")
    print("3. DES")
    print("4. AES")
    print("9. Exit")

    choice = input("Choose an option (1/2/3/4/9): ").strip()

    # CAESAR
    if choice == "1":
        print("Asura Caesar Cipher")
        print("-------------------------------------------")
        print("1. Encrypt")
        print("2. Decrypt")
        print("9. Back")
        sub = input("Choose an option (1/2/9): ").strip()

        if sub in {"1", "2"}:
            text = input("Enter message: ")
            shift = int(input("Enter shift value: "))

            if sub == "1":
                result = ceasarCipherEncrypt(text, shift)
                print(f"\n🔒 Encrypted Message: {result}")
            else:
                result = ceaserCipherDecrypt(text, shift)
                print(f"\n🔓 Decrypted Message: {result}")
        else:
            print("Goodbye from Asura!")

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
                text = input("Enter message to encrypt: ")
                result = affineEncrypt(text, a, b)
                print(f"\n🔒 Encrypted Message: {result}")
            else:
                text = input("Enter message to decrypt: ")
                result = affineDecrypt(text, a, b)
                print(f"\n🔓 Decrypted Message: {result}")
        else:
            print("Goodbye from Asura!")

    # DES
    elif choice == "3":
        print("Asura DES")
        print("-------------------------------------------")
        print("1. Encrypt")
        print("2. Decrypt")
        print("9. Back")
        sub = input("Choose an option (1/2/9): ").strip()

        key = input("Enter 8-character key (e.g. 'ASURA123'): ")
        if len(key) != 8:
            print("Key must be exactly 8 characters long.")
            return

        if sub == "1":
            msg = input("Enter message to encrypt: ")
            encrypted = desEncrypt(msg, key)
            print(f"\n🔒 Encrypted (hex): {encrypted}")
        elif sub == "2":
            cipher = input("Enter hex ciphertext to decrypt: ")
            decrypted = desDecrypt(cipher, key)
            print(f"\n🔓 Decrypted Message: {decrypted}")
        else:
            print("Goodbye from Asura!")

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
            msg = input("Enter message to encrypt: ")
            encrypted = aesEncrypt(msg, password)
            print(f"\n🔒 Encrypted (base64): {encrypted}")
        elif sub == "2":
            cipher = input("Enter base64 ciphertext to decrypt: ")
            decrypted = aesDecrypt(cipher, password)
            print(f"\n🔓 Decrypted Message: {decrypted}")
        else:
            print("Goodbye from Asura!")

    else:
        print("Goodbye from Asura!")


if __name__ == "__main__":
    main()
