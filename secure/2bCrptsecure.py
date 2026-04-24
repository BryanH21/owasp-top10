# OWASP A02:2021 - Cryptographic Failures — SECURE VERSION (Python)
# Fix: Use bcrypt instead of SHA-1 or MD5.
# Automatically generates a unique salt per hash and uses an adaptive work factor.

import bcrypt

def hash_password(password: str) -> bytes:
    # bcrypt generates a cryptographically random salt and embeds it in the hash output
    return bcrypt.hashpw(password.encode('utf-8'), bcrypt.gensalt(rounds=12))

def verify_password(password: str, hashed: bytes) -> bool:
    # checkpw is constant-time, preventing timing-based side-channel attacks
    return bcrypt.checkpw(password.encode('utf-8'), hashed)
