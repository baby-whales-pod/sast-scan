import hashlib

# Safe: SHA-256 is cryptographically strong
def hash_password(password):
    return hashlib.sha256(password.encode()).hexdigest()
