"""Per-recipe transformation, syntax/compile, functional, security, and negative tests for all 4 languages."""

from __future__ import annotations

import ast
import importlib.util
from pathlib import Path

from qshield_migration.adapters import get_adapter
from qshield_migration.adapters.base import ByteSpanEdit, apply_byte_edits
from qshield_migration.analysis import MultiLanguageCryptoAnalyzer
from qshield_migration.detection import LanguageDetector
from qshield_migration.recipes import RecipeRegistry
from qshield_migration.schemas import FindingDisposition, Language
from qshield_migration.validation import ValidationEngine


def _run_file_migration(tmp_path: Path, rel_path: str, content: str):
    fpath = tmp_path / rel_path
    fpath.parent.mkdir(parents=True, exist_ok=True)
    fpath.write_text(content, encoding="utf-8")

    detector = LanguageDetector()
    _ev, manifests, file_langs = detector.detect(tmp_path)
    analyzer = MultiLanguageCryptoAnalyzer()
    findings = analyzer.analyze_repository(tmp_path, file_langs, manifests)
    registry = RecipeRegistry()

    pairs = []
    for f in findings:
        if not f.is_insecure:
            f.disposition = FindingDisposition.NOT_APPLICABLE
            continue
        rec, reason = registry.match_finding(f)
        if rec:
            f.matched_recipe_id = rec.recipe_id
            f.disposition = FindingDisposition.ELIGIBLE
            pairs.append((f, rec))
        else:
            f.disposition = FindingDisposition.MANUAL_REVIEW
            f.manual_review_reason = reason

    lang = file_langs[rel_path]
    adapter = get_adapter(lang)
    assert adapter is not None
    res = adapter.transform_file(fpath, rel_path, pairs)
    if res.changed:
        fpath.write_text(res.migrated_content, encoding="utf-8")
        for f in findings:
            if f.finding_id in res.transformed_finding_ids:
                f.disposition = FindingDisposition.TRANSFORMED
    val = ValidationEngine().validate(
        tmp_path,
        file_langs,
        [rel_path] if res.changed else [],
        findings,
        [],
    )
    return res, findings, val, fpath


def test_python_password_and_checksum_negative(tmp_path: Path):
    code = '''
import hashlib

def hash_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()

def verify_password(password: str, stored_hash: str) -> bool:
    return hashlib.md5(password.encode("utf-8")).hexdigest() == stored_hash

def compute_cache_etag(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
'''
    res, findings, val, fpath = _run_file_migration(tmp_path, "auth.py", code)
    assert res.changed
    assert "PY-PASSWORD-MD5-001" in res.applied_recipes
    assert "PasswordHasher" in res.migrated_content
    # Negative assertion: non-security ETag checksum must remain untouched!
    assert "def compute_cache_etag(data: bytes) -> str:\n    return hashlib.md5(data).hexdigest()" in res.migrated_content
    assert val.stages["functional"] == "PASSED"
    assert val.stages["security"] == "PASSED"

    # Load transformed module and verify real functions
    spec = importlib.util.spec_from_file_location("migrated_auth", fpath)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)  # type: ignore[union-attr]
    h = mod.hash_password("MyStr0ng!Pass")
    assert h.startswith("$argon2")
    assert mod.verify_password("MyStr0ng!Pass", h) is True
    assert mod.verify_password("wrong", h) is False


def test_python_cipher_aesgcm_and_random_and_hardcoded_isolation(tmp_path: Path):
    code = '''
import hashlib
import random
from Crypto.Cipher import AES

API_SECRET_KEY = "do-not-auto-rotate"

def encrypt_data(plaintext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    pad = 16 - (len(plaintext) % 16)
    return cipher.encrypt(plaintext + bytes([pad]) * pad)

def decrypt_data(ciphertext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    raw = cipher.decrypt(ciphertext)
    return raw[:-raw[-1]]

def hash_document_integrity(doc: bytes) -> str:
    return hashlib.sha1(doc).hexdigest()

def generate_reset_token() -> int:
    return random.randint(100000, 999999)

def simulate_monte_carlo() -> float:
    return random.random()
'''
    res, findings, val, fpath = _run_file_migration(tmp_path, "enc.py", code)
    assert res.changed
    assert set(res.applied_recipes) == {"PY-CIPHER-AESGCM-001", "PY-HASH-SHA256-001", "PY-RANDOM-SECRETS-001"}
    assert "hashlib.sha256(doc)" in res.migrated_content
    assert "secrets.randbelow" in res.migrated_content
    # Negative assertion: simulation random.random() untouched!
    assert "def simulate_monte_carlo() -> float:\n    return random.random()" in res.migrated_content
    # Hardcoded key isolated for manual review
    assert any(f.algorithm == "HARDCODED_KEY" and f.disposition == FindingDisposition.MANUAL_REVIEW for f in findings)
    assert val.stages["syntax"] == "PASSED"
    assert val.stages["functional"] == "PASSED"
    assert val.stages["security"] == "PASSED"


def test_java_all_recipes_compile_and_run(tmp_path: Path):
    java_auth = '''
package demo;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Random;

public class AuthDemo {
    public static String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] d = md.digest(password.getBytes(StandardCharsets.UTF_8));
        return new String(d, StandardCharsets.UTF_8);
    }

    public static boolean verifyPassword(String password, String storedHash) throws Exception {
        return hashPassword(password).equals(storedHash);
    }

    public static String generateToken() {
        Random rng = new Random();
        return Long.toHexString(rng.nextLong());
    }

    public static byte[] signData(byte[] data, PrivateKey key) throws Exception {
        Signature s = Signature.getInstance("SHA1withRSA");
        s.initSign(key);
        s.update(data);
        return s.sign();
    }

    public static String digestDocument(byte[] data) throws Exception {
        MessageDigest md = MessageDigest.getInstance("SHA-1");
        return new String(md.digest(data), StandardCharsets.UTF_8);
    }
}
'''
    res, _findings, val, _p = _run_file_migration(tmp_path, "demo/AuthDemo.java", java_auth)
    assert res.changed
    assert set(res.applied_recipes) == {
        "JAVA-PASSWORD-PBKDF2-001",
        "JAVA-RANDOM-SECURE-001",
        "JAVA-SIGN-SHA256-001",
        "JAVA-HASH-SHA256-001",
    }
    assert "PBKDF2WithHmacSHA256" in res.migrated_content
    assert "SecureRandom" in res.migrated_content
    assert '"SHA256withRSA"' in res.migrated_content
    assert '"SHA-256"' in res.migrated_content
    assert val.stages["syntax"] == "PASSED"
    assert val.stages["functional"] == "PASSED"
    assert val.stages["security"] == "PASSED"

    java_enc = '''
package demo;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public class EncDemo {
    public static byte[] encryptBytes(byte[] plaintext, SecretKey key) throws Exception {
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
        c.init(Cipher.ENCRYPT_MODE, key);
        return c.doFinal(plaintext);
    }

    public static byte[] decryptBytes(byte[] ciphertext, SecretKey key) throws Exception {
        Cipher c = Cipher.getInstance("DES/ECB/PKCS5Padding");
        c.init(Cipher.DECRYPT_MODE, key);
        return c.doFinal(ciphertext);
    }
}
'''
    res2, _f2, val2, _p2 = _run_file_migration(tmp_path, "demo/EncDemo.java", java_enc)
    assert res2.changed
    assert "JAVA-CIPHER-AESGCM-001" in res2.applied_recipes
    assert '"AES/GCM/NoPadding"' in res2.migrated_content
    assert val2.stages["syntax"] == "PASSED"
    assert val2.stages["functional"] == "PASSED"
    assert val2.stages["security"] == "PASSED"


def test_c_all_recipes_ast_and_security(tmp_path: Path):
    c_code = '''
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>
#include <openssl/md5.h>

int hash_user_password(const char *password, char *out_hex) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);
    EVP_CIPHER_CTX_free((EVP_CIPHER_CTX*)0);
    return 1;
}

void hash_integrity_data(const unsigned char *data, size_t len, unsigned char *out) {
    MD5(data, len, out);
}

int encrypt_record(const unsigned char *pt, int len, const unsigned char *key, unsigned char *ct) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, NULL);
    EVP_EncryptUpdate(ctx, ct, &outl, pt, len);
    EVP_CIPHER_CTX_free(ctx);
    return outl;
}

int generate_api_token(void) {
    return rand();
}

int simulate_dice(void) {
    return rand() % 6;
}
'''
    res, _f, val, _p = _run_file_migration(tmp_path, "sec.c", c_code)
    assert res.changed
    assert set(res.applied_recipes) == {
        "C-PASSWORD-PBKDF2-001",
        "C-HASH-EVP-SHA256-001",
        "C-CIPHER-AESGCM-001",
        "C-RANDOM-OPENSSL-001",
    }
    assert "PKCS5_PBKDF2_HMAC" in res.migrated_content
    assert "qshield_sha256_digest" in res.migrated_content
    assert "EVP_aes_256_gcm()" in res.migrated_content
    assert "qshield_secure_rand_int()" in res.migrated_content
    # Negative assertion: simulate_dice keeps rand()
    assert "int simulate_dice(void) {\n    return rand() % 6;\n}" in res.migrated_content
    assert val.stages["security"] == "PASSED"


def test_cpp_all_recipes_ast_and_security(tmp_path: Path):
    cpp_code = '''
#include <cstdlib>
#include <string>
#include <vector>
#include <openssl/evp.h>

std::string hashUserPassword(const std::string& password) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);
    EVP_MD_CTX_free(ctx);
    return "";
}

void hashIntegrityPayload(const unsigned char* data, size_t len, unsigned char* out) {
    SHA1(data, len, out);
}

int encryptSecret(const unsigned char* pt, int len, const unsigned char* key, unsigned char* out) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), nullptr, key, nullptr);
    EVP_EncryptUpdate(ctx, out, &outl, pt, len);
    EVP_CIPHER_CTX_free(ctx);
    return outl;
}

unsigned int generateSessionToken() {
    return static_cast<unsigned int>(rand());
}
'''
    res, _f, val, _p = _run_file_migration(tmp_path, "sec.cpp", cpp_code)
    assert res.changed
    assert set(res.applied_recipes) == {
        "CPP-PASSWORD-PBKDF2-001",
        "CPP-HASH-EVP-SHA256-001",
        "CPP-CIPHER-AESGCM-001",
        "CPP-RANDOM-OPENSSL-001",
    }
    assert "qshield::hash_password_pbkdf2(password)" in res.migrated_content
    assert "EVP_sha256()" in res.migrated_content
    assert "EVP_aes_256_gcm()" in res.migrated_content
    assert "qshield::secure_random_uint32()" in res.migrated_content
    assert val.stages["security"] == "PASSED"


def test_conflicting_byte_span_edits_rejected():
    src = b"hello world"
    edits = [
        ByteSpanEdit(0, 5, "hi", "F1", "R1"),
        ByteSpanEdit(3, 8, "conflict", "F2", "R2"),
    ]
    out, accepted, conflicts = apply_byte_edits(src, edits)
    assert out == "hi world"
    assert len(accepted) == 1
    assert len(conflicts) == 1 and conflicts[0][0] == "F2"
