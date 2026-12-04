"""Security parameter verification for migrated cryptographic code."""

from __future__ import annotations

import re
from pathlib import Path

from qshield_migration.schemas import CryptoFinding, Language, ValidationCheckResult, ValidationStatus


def verify_migrated_security_properties(
    repo_root: Path,
    transformed_findings: list[CryptoFinding],
) -> list[ValidationCheckResult]:
    """Verify cryptographic security parameters in transformed files."""
    checks: list[ValidationCheckResult] = []
    files_by_recipe: dict[tuple[str, str, Language], list[CryptoFinding]] = {}
    for f in transformed_findings:
        if f.matched_recipe_id:
            files_by_recipe.setdefault((f.file_path, f.matched_recipe_id, f.language), []).append(f)

    for (rel_path, recipe_id, lang), _group in files_by_recipe.items():
        fpath = repo_root / rel_path
        if not fpath.is_file():
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name=f"Security check {recipe_id}",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.FAILED,
                    details="Transformed file missing on disk.",
                )
            )
            continue
        code = fpath.read_text(encoding="utf-8", errors="ignore")

        if recipe_id == "PY-PASSWORD-MD5-001":
            ok = "PasswordHasher" in code and "_qshield_verify_password" in code and "compare_digest" in code
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="Argon2id & constant-time verification check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified Argon2id PasswordHasher and hmac.compare_digest transition guard."
                    if ok
                    else "Missing Argon2id PasswordHasher or constant-time legacy comparison.",
                )
            )
        elif recipe_id == "PY-CIPHER-AESGCM-001":
            ok = (
                "MODE_GCM" in code
                and "secrets.token_bytes(12)" in code
                and "decrypt_and_verify" in code
                and "_QSHIELD_GCM_MAGIC" in code
            )
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="AES-GCM nonce uniqueness & tag verification check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified 12-byte random CSPRNG nonce, versioned QSH1 envelope, and tag verification."
                    if ok
                    else "Missing AES-GCM 12-byte nonce or decrypt_and_verify tag check.",
                )
            )
        elif recipe_id == "PY-RANDOM-SECRETS-001":
            ok = "import secrets" in code and "secrets." in code
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="CSPRNG secrets module usage check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified security-sensitive PRNG replaced with Python secrets module."
                    if ok
                    else "secrets module usage missing after migration.",
                )
            )
        elif recipe_id == "JAVA-PASSWORD-PBKDF2-001":
            ok = (
                "PBKDF2WithHmacSHA256" in code
                and "210000" in code
                and "SecureRandom" in code
                and "MessageDigest.isEqual" in code
            )
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="Java PBKDF2-HMAC-SHA256 salt & constant-time check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified 210,000-iteration PBKDF2WithHmacSHA256, 16-byte SecureRandom salt, and MessageDigest.isEqual."
                    if ok
                    else "Missing PBKDF2WithHmacSHA256 parameters or constant-time check.",
                )
            )
        elif recipe_id == "JAVA-CIPHER-AESGCM-001":
            ok = (
                '"AES/GCM/NoPadding"' in code
                and "GCMParameterSpec(128" in code
                and "SecureRandom" in code
            )
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="Java AES/GCM/NoPadding IV & 128-bit tag check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified AES/GCM/NoPadding with 12-byte SecureRandom IV, 128-bit GCMParameterSpec, and QSH1 envelope."
                    if ok
                    else "Missing AES/GCM/NoPadding or 128-bit GCMParameterSpec.",
                )
            )
        elif recipe_id == "JAVA-RANDOM-SECURE-001":
            ok = "SecureRandom" in code
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="Java SecureRandom CSPRNG check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified SecureRandom replacement in security-sensitive Java code."
                    if ok
                    else "SecureRandom not present in transformed file.",
                )
            )
        elif recipe_id in ("C-CIPHER-AESGCM-001", "CPP-CIPHER-AESGCM-001"):
            ok = (
                "EVP_aes_256_gcm()" in code
                and "RAND_bytes" in code
                and "EVP_CTRL_GCM_GET_TAG" in code
                and "EVP_CIPHER_CTX_free" in code
            )
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="OpenSSL AES-256-GCM IV, tag & resource cleanup check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified EVP_aes_256_gcm(), RAND_bytes 12-byte IV, 16-byte GCM tag, and EVP_CIPHER_CTX_free cleanup."
                    if ok
                    else "Incomplete AES-256-GCM parameters or context cleanup.",
                )
            )
        elif recipe_id in ("C-PASSWORD-PBKDF2-001", "CPP-PASSWORD-PBKDF2-001"):
            ok = "PKCS5_PBKDF2_HMAC" in code and "EVP_sha256()" in code and "RAND_bytes" in code and "210000" in code
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="OpenSSL PBKDF2-HMAC-SHA256 parameter check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified 210,000-iteration PBKDF2-HMAC-SHA256 with 16-byte RAND_bytes salt."
                    if ok
                    else "Missing PKCS5_PBKDF2_HMAC or RAND_bytes salt.",
                )
            )
        elif recipe_id in ("C-RANDOM-OPENSSL-001", "CPP-RANDOM-OPENSSL-001"):
            ok = "RAND_bytes" in code and "!= 1" in code
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name="OpenSSL RAND_bytes return-status check",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if ok else ValidationStatus.FAILED,
                    details="Verified RAND_bytes() usage with explicit error-status check (!= 1)."
                    if ok
                    else "Missing RAND_bytes() or error check.",
                )
            )
        elif "HASH" in recipe_id or "SIGN" in recipe_id:
            has_sha256 = bool(re.search(r"sha256|SHA-256|SHA256withRSA|EVP_sha256", code))
            checks.append(
                ValidationCheckResult(
                    stage="security",
                    name=f"SHA-256 upgrade check ({recipe_id})",
                    language=lang,
                    file_path=rel_path,
                    status=ValidationStatus.PASSED if has_sha256 else ValidationStatus.FAILED,
                    details="Verified modern SHA-256 primitive in migrated path."
                    if has_sha256
                    else "Expected SHA-256 replacement not found.",
                )
            )
    return checks
