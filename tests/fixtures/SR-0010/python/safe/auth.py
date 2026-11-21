import hashlib

import argon2


def hash_password(password):
    return argon2.PasswordHasher().hash(password)
