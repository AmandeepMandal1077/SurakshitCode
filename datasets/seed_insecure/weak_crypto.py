# Vulnerable: Weak cryptography
import hashlib
import random
import string

def hash_password(password):
    """Hash a password with MD5 - VULNERABLE, weak algorithm."""
    return hashlib.md5(password.encode()).hexdigest()

def generate_token(length=8):
    """Generate a random token - VULNERABLE, uses insecure random."""
    chars = string.ascii_letters + string.digits
    return "".join(random.choice(chars) for _ in range(length))

def encrypt_data(data, key):
    """XOR 'encryption' - VULNERABLE, trivially reversible."""
    return bytes(b ^ key for b in data.encode())

if __name__ == "__main__":
    print(hash_password("password123"))
    print(generate_token())
