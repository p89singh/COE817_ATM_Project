import base64
import hashlib
import hmac as stdlib_hmac
import os
from decimal import Decimal, InvalidOperation, ROUND_HALF_UP

from config import PBKDF2_ITERATIONS


def hash_password(password: str, salt: bytes | None = None) -> tuple[str, str]:
    if salt is None:
        salt = os.urandom(16)

    pw_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        PBKDF2_ITERATIONS,
    )

    return (
        base64.b64encode(salt).decode(),
        base64.b64encode(pw_hash).decode(),
    )


def verify_password(password: str, salt_b64: str, hash_b64: str) -> bool:
    salt = base64.b64decode(salt_b64.encode())
    expected = base64.b64decode(hash_b64.encode())

    pw_hash = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode(),
        salt,
        PBKDF2_ITERATIONS,
    )

    return stdlib_hmac.compare_digest(pw_hash, expected)


def validate_username(username: str) -> tuple[bool, str]:
    if username is None:
        return False, "Username is required."

    username = username.strip()

    if len(username) < 3:
        return False, "Username must be at least 3 characters long."

    allowed = set("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-")
    if any(ch not in allowed for ch in username):
        return False, "Username can only contain letters, numbers, underscores, and hyphens."

    return True, ""


def validate_password(password: str) -> tuple[bool, str]:
    if password is None or len(password) < 6:
        return False, "Password must be at least 6 characters long."
    return True, ""


def parse_amount(amount_str: str) -> Decimal:
    if amount_str is None:
        raise InvalidOperation("Missing amount")

    amount = Decimal(str(amount_str)).quantize(Decimal("0.01"), rounding=ROUND_HALF_UP)

    if amount <= Decimal("0.00"):
        raise InvalidOperation("Amount must be greater than zero.")

    return amount