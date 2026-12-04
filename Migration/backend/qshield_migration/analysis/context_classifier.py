"""Purpose-aware cryptographic operation classifier based on AST context."""

from __future__ import annotations

import re

from qshield_migration.schemas import CryptoOperation

_PASSWORD_HINTS = re.compile(
    r"\b(?:password|passwd|pwd|pass hash|pw hash|user pass|credential|verify password|"
    r"check password|hash password|create user|authenticate|login|signup|register)\b",
    re.IGNORECASE,
)

_NON_SECURITY_HASH_HINTS = re.compile(
    r"\b(?:checksum|etag|cache key|dedup|content id|crc|non security|"
    r"display id|short id|bucket key|file fingerprint)\b",
    re.IGNORECASE,
)

_SECURITY_RANDOM_HINTS = re.compile(
    r"\b(?:token|secret|key|nonce|iv|salt|otp|session|csrf|api key|reset code|"
    r"auth|pin|challenge|voucher|bearer|encryption|generate key|generate token|"
    r"generate salt|random bytes|rand bytes)\b",
    re.IGNORECASE,
)

_NON_SECURITY_RANDOM_HINTS = re.compile(
    r"\b(?:simulate|simulation|monte carlo|dice|roll|game|shuffle|sample|"
    r"jitter|backoff|mock|fixture|test score|plot|noise|particle)\b",
    re.IGNORECASE,
)

_HARDCODED_KEY_VAR_HINTS = re.compile(
    r"(?:secret|aes|des|cipher|hmac|enc|signing|master|private).*key|key.*(?:secret|aes|des|hmac)",
    re.IGNORECASE,
)

_DECRYPT_HINTS = re.compile(r"\b(?:decrypt|decryption|unseal|open|decode_cipher|DECRYPT_MODE|DecryptInit)\b", re.IGNORECASE)
_ENCRYPT_HINTS = re.compile(r"\b(?:encrypt|encryption|seal|protect|cipher_text|ENCRYPT_MODE|EncryptInit)\b", re.IGNORECASE)
_VERIFY_HINTS = re.compile(r"\b(?:verify|check|validate|compare|verify_password|verifyPassword)\b", re.IGNORECASE)


def _normalize_identifiers(text: str) -> str:
    """Split camelCase and snake_case identifiers into space-separated tokens for context matching."""
    split_camel = re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", text)
    return split_camel.replace("_", " ")


def classify_hash_operation(
    *,
    function_name: str | None = None,
    class_name: str | None = None,
    target_names: str = "",
    surrounding_code: str = "",
) -> tuple[CryptoOperation, float, str]:
    """Determine whether a hash call is password hashing, general hashing, checksum, or unknown."""
    combined = _normalize_identifiers(" ".join(filter(None, [function_name, class_name, target_names, surrounding_code])))
    if _PASSWORD_HINTS.search(combined):
        if _VERIFY_HINTS.search(_normalize_identifiers(function_name or "")) or _VERIFY_HINTS.search(_normalize_identifiers(target_names)):
            return (
                CryptoOperation.PASSWORD_VERIFICATION,
                0.92,
                "Enclosing symbol or variable context indicates password verification.",
            )
        return (
            CryptoOperation.PASSWORD_HASHING,
            0.92,
            "Enclosing symbol or variable context indicates password storage/hashing.",
        )
    if _NON_SECURITY_HASH_HINTS.search(combined):
        return (
            CryptoOperation.NON_SECURITY_CHECKSUM,
            0.85,
            "Context indicates non-security checksum, cache key, or ETag usage.",
        )
    if re.search(r"\b(?:digest|signature|integrity|hmac|verify|sign|hash data|hash file|file hash|hash document|document)\b", combined, re.I):
        return (
            CryptoOperation.GENERAL_HASHING,
            0.88,
            "Context indicates security/integrity general-purpose cryptographic hashing.",
        )
    return (
        CryptoOperation.UNKNOWN,
        0.55,
        "Hash purpose could not be determined unambiguously from surrounding AST context.",
    )


def classify_random_operation(
    *,
    function_name: str | None = None,
    class_name: str | None = None,
    target_names: str = "",
    surrounding_code: str = "",
) -> tuple[CryptoOperation, float, str]:
    """Distinguish security-sensitive random generation from simulation/non-security random usage."""
    combined = _normalize_identifiers(" ".join(filter(None, [function_name, class_name, target_names, surrounding_code])))
    if _SECURITY_RANDOM_HINTS.search(combined):
        return (
            CryptoOperation.RANDOM_GENERATION,
            0.9,
            "Context indicates security-sensitive random generation (token/key/nonce/salt/OTP).",
        )
    if _NON_SECURITY_RANDOM_HINTS.search(combined):
        return (
            CryptoOperation.NON_SECURITY_RANDOM,
            0.88,
            "Context indicates non-security simulation, sampling, or game logic.",
        )
    return (
        CryptoOperation.UNKNOWN,
        0.5,
        "PRNG usage purpose is ambiguous; requires manual verification before altering.",
    )


def classify_cipher_operation(
    *,
    function_name: str | None = None,
    surrounding_code: str = "",
) -> CryptoOperation:
    text = f"{function_name or ''} {surrounding_code}"
    if _DECRYPT_HINTS.search(text) and not _ENCRYPT_HINTS.search(function_name or ""):
        return CryptoOperation.DATA_DECRYPTION
    if _ENCRYPT_HINTS.search(text):
        return CryptoOperation.DATA_ENCRYPTION
    return CryptoOperation.DATA_ENCRYPTION


def is_hardcoded_key_var(name: str) -> bool:
    return bool(_HARDCODED_KEY_VAR_HINTS.search(name))
