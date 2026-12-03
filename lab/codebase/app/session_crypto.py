"""Current session-crypto module -- migrated off the legacy helpers."""
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import x25519, ed25519
import hashlib


def hash_for_integrity_check(data: bytes) -> bytes:
    return hashlib.sha256(data).digest()


def encrypt_session_blob(key: bytes, nonce: bytes, data: bytes) -> bytes:
    return AESGCM(key).encrypt(nonce, data, None)


def generate_key_exchange_keypair():
    return x25519.X25519PrivateKey.generate()


def generate_signing_keypair():
    return ed25519.Ed25519PrivateKey.generate()
