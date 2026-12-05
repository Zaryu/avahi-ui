"""Argon2id password hashing and validation."""

from __future__ import annotations

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

_HASHER = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=2)

MIN_PASSWORD_LENGTH = 10


def validate_password_strength(password: str) -> str | None:
    """Return an error description if password is too weak, else None."""
    if len(password) < MIN_PASSWORD_LENGTH:
        return f"Password must be at least {MIN_PASSWORD_LENGTH} characters long."
    if len(password) > 256:
        return "Password must be 256 characters or fewer."
    return None


def hash_password(password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _HASHER.hash(password)


def verify_password(password_hash: str, password: str) -> tuple[bool, str | None]:
    """Verify a password against an Argon2id hash.

    Returns (is_valid, upgraded_hash_if_needed).
    """
    try:
        valid = _HASHER.verify(password_hash, password)
    except VerifyMismatchError:
        return False, None
    except Exception:
        return False, None

    if valid and _HASHER.check_needs_rehash(password_hash):
        return True, _HASHER.hash(password)
    return valid, None
