"""ID helpers. ULIDs are 26-char Crockford base32: 48-bit ms timestamp + 80 random bits."""
import hashlib
import os
import time

_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"


def new_ulid() -> str:
    n = (int(time.time() * 1000) << 80) | int.from_bytes(os.urandom(10), "big")
    return "".join(_ALPHABET[(n >> (5 * i)) & 31] for i in range(25, -1, -1))


def claim_id() -> str:
    return f"CLM-{new_ulid()}"


def apr_id() -> str:
    return f"APR-{new_ulid()}"


def mod_id() -> str:
    return f"MOD-{new_ulid()}"


def esc_id() -> str:
    return f"ESC-{new_ulid()}"


def esc_id_for(claim_id: str) -> str:
    """Deterministic escalation id per claim (escalate is idempotent on claim_id):
    ESC- plus 26 Crockford base32 chars of sha256(claim_id)."""
    n = int.from_bytes(hashlib.sha256(claim_id.encode()).digest()[:17], "big") >> 6  # 130 bits
    return "ESC-" + "".join(_ALPHABET[(n >> (5 * i)) & 31] for i in range(25, -1, -1))
