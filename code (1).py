import os
import base64
import json
import getpass
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives import constant_time

backend = default_backend()

# Generate key from password
def derive_key(password: str, salt: bytes):
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=390000,
        backend=backend
    )
    return base64.urlsafe_b64encode(kdf.derive(password.encode()))

# Encrypt file
def encrypt_file(filepath):
    password = getpass.getpass("Enter password: ")
    description = input("Enter file description: ")

    salt = os.urandom(16)
    key = derive_key(password, salt)
    fernet = Fernet(key)

    with open(filepath, 'rb') as f:
        data = f.read()

    encrypted_data = fernet.encrypt(data)

    output_data = {
        "salt": base64.b64encode(salt).decode(),
        "description": description,
        "encrypted_data": encrypted_data.decode()
    }

    output_file = filepath + ".secure"
    with open(output_file, 'w') as f:
        json.dump(output_data, f)

    print(f"\nEncrypted file saved as: {output_file}")

# Decrypt file
def decrypt_file(filepath):
    password = getpass.getpass("Enter password: ")

    with open(filepath, 'r') as f:
        content = json.load(f)

    salt = base64.b64decode(content["salt"])
    encrypted_data = content["encrypted_data"].encode()

    key = derive_key(password, salt)
    fernet = Fernet(key)

    try:
        decrypted_data = fernet.decrypt(encrypted_data)
    except Exception:
        print("Invalid password or corrupted file.")
        return

    output_file = filepath.replace(".secure", ".decrypted")
    with open(output_file, 'wb') as f:
        f.write(decrypted_data)

    print("\nDecryption successful!")
    print("Description:", content["description"])
    print("Decrypted file saved as:", output_file)

# Menu
def main():
    print("Secure File Encryption Tool")
    print("1. Encrypt File")
    print("2. Decrypt File")

    choice = input("Choose option: ")

    filepath = input("Enter file path: ")

    if not os.path.exists(filepath):
        print("File does not exist.")
        return

    if choice == "1":
        encrypt_file(filepath)
    elif choice == "2":
        decrypt_file(filepath)
    else:
        print("Invalid choice.")

if __name__ == "__main__":
    main()
