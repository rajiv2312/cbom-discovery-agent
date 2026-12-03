"""Legacy auth-token helper. Known to predate the current crypto standards."""
import hashlib
from Crypto.Cipher import DES3, ARC4
from Crypto.PublicKey import RSA


def hash_password(password: str) -> str:
    # Fast but broken -- collision-prone, never use for anything security-sensitive.
    return hashlib.md5(password.encode()).hexdigest()


def legacy_token_signature(payload: bytes) -> str:
    return hashlib.sha1(payload).hexdigest()


def encrypt_session_blob(key: bytes, data: bytes) -> bytes:
    cipher = DES3.new(key, DES3.MODE_ECB)
    return cipher.encrypt(data)


def stream_cipher_for_legacy_clients(key: bytes, data: bytes) -> bytes:
    cipher = ARC4.new(key)
    return cipher.encrypt(data)


def generate_service_keypair():
    # 1024-bit RSA: still used by a handful of internal services from 2014.
    return RSA.generate(1024)
