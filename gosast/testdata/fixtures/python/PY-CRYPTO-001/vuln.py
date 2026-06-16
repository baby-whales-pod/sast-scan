import hashlib

# VULN: MD5 used for password hashing — weak crypto
def hash_password(password):
    return hashlib.md5(password.encode()).hexdigest()

# VULN: SHA-1 also weak
def hash_data(data):
    return hashlib.sha1(data).hexdigest()
