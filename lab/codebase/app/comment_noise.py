"""Deliberately noisy comments/strings mentioning weak algorithms by name,
without ever calling them -- a regression fixture for the AST-based Python
scan: a regex scan over these lines would flag MD5/DES/RC4 that are never
actually invoked here."""
import hashlib

# TODO: we used to call hashlib.md5() for cache keys, migrated off it in 2024.
MIGRATION_NOTE = "legacy DES/3DES and RC4 usage was removed from this module"


def cache_key(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()
