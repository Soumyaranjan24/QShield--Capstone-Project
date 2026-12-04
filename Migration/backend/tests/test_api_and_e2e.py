"""End-to-end API and mixed-language repository workflow verification tests."""

from __future__ import annotations

import io
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient

from app.config import Settings
from app.main import create_app
from tests.conftest import make_zip_bytes


def _build_mixed_language_test_zip() -> bytes:
    """Create an ephemeral in-memory mixed-language repository archive for E2E testing."""
    return make_zip_bytes(
        {
            "python/auth.py": '''"""Mixed-language test fixture: Python authentication and checksum."""
import hashlib as hl


def hash_user_password(password: str) -> str:
    return hl.md5(password.encode("utf-8")).hexdigest()


def verify_user_password(password: str, stored_hash: str) -> bool:
    return hl.md5(password.encode("utf-8")).hexdigest() == stored_hash


def compute_cache_etag(payload: bytes) -> str:
    """Non-security cache ETag checksum; must NOT be treated as password hashing."""
    return hl.md5(payload).hexdigest()
''',
            "python/encryption.py": '''"""Mixed-language test fixture: Python symmetric encryption, PRNG, and hardcoded key."""
import hashlib
import random
from Crypto.Cipher import AES

LEGACY_EXPORT_SECRET_KEY = "fixture-hardcoded-key-do-not-use"


def encrypt_record(plaintext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    pad_len = 16 - (len(plaintext) % 16)
    return cipher.encrypt(plaintext + bytes([pad_len]) * pad_len)


def decrypt_record(ciphertext: bytes, key: bytes) -> bytes:
    cipher = AES.new(key, AES.MODE_ECB)
    padded = cipher.decrypt(ciphertext)
    return padded[:-padded[-1]]


def hash_document_integrity(document: bytes) -> str:
    return hashlib.sha1(document).hexdigest()


def generate_otp_token() -> int:
    return random.randint(100000, 999999)


def simulate_dice_roll() -> int:
    return random.randint(1, 6)
''',
            "java/AuthenticationService.java": '''package com.qshield.fixture;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.Signature;
import java.util.Random;

public class AuthenticationService {
    public static String hashPassword(String password) throws Exception {
        MessageDigest md = MessageDigest.getInstance("MD5");
        byte[] digest = md.digest(password.getBytes(StandardCharsets.UTF_8));
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    public static boolean verifyPassword(String password, String storedHash) throws Exception {
        return hashPassword(password).equals(storedHash);
    }

    public static String generateSessionToken() {
        Random rng = new Random();
        return Long.toHexString(rng.nextLong());
    }

    public static byte[] signPayload(byte[] data, PrivateKey privateKey) throws Exception {
        Signature sig = Signature.getInstance("SHA1withRSA");
        sig.initSign(privateKey);
        sig.update(data);
        return sig.sign();
    }
}
''',
            "java/EncryptionService.java": '''package com.qshield.fixture;

import javax.crypto.Cipher;
import javax.crypto.SecretKey;

public class EncryptionService {
    public static byte[] encryptPayload(byte[] plaintext, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key);
        return cipher.doFinal(plaintext);
    }

    public static byte[] decryptPayload(byte[] ciphertext, SecretKey key) throws Exception {
        Cipher cipher = Cipher.getInstance("AES/ECB/PKCS5Padding");
        cipher.init(Cipher.DECRYPT_MODE, key);
        return cipher.doFinal(ciphertext);
    }
}
''',
            "c/security.c": '''#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <openssl/evp.h>

int hash_user_password(const char *password, char *out_hex) {
    EVP_MD_CTX *ctx = EVP_MD_CTX_new();
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int dlen = 0;
    if (!ctx) return 0;
    EVP_DigestInit_ex(ctx, EVP_md5(), NULL);
    EVP_DigestUpdate(ctx, password, strlen(password));
    EVP_DigestFinal_ex(ctx, digest, &dlen);
    EVP_MD_CTX_free(ctx);
    return 1;
}

int generate_api_token_seed(void) {
    return rand();
}
''',
            "c/crypto.c": '''#include <stddef.h>
#include <openssl/evp.h>
#include <openssl/md5.h>

void hash_document_integrity(const unsigned char *data, size_t len, unsigned char *out) {
    MD5(data, len, out);
}

int encrypt_buffer_legacy(
    const unsigned char *plaintext, int len,
    const unsigned char *key, const unsigned char *iv,
    unsigned char *ciphertext
) {
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    if (!ctx) return -1;
    EVP_EncryptInit_ex(ctx, EVP_aes_128_ecb(), NULL, key, iv);
    EVP_EncryptUpdate(ctx, ciphertext, &outl, plaintext, len);
    EVP_CIPHER_CTX_free(ctx);
    return outl;
}
''',
            "cpp/auth.cpp": '''#include <cstdlib>
#include <string>
#include <openssl/evp.h>

namespace fixture {
std::string hashPassword(const std::string& password) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    EVP_DigestInit_ex(ctx, EVP_md5(), nullptr);
    EVP_MD_CTX_free(ctx);
    return "";
}

unsigned int generateOtpToken() {
    return static_cast<unsigned int>(rand());
}
}
''',
            "cpp/crypto_utils.cpp": '''#include <cstddef>
#include <vector>
#include <openssl/evp.h>

namespace fixture {
std::vector<unsigned char> hashDocumentIntegrity(const unsigned char* data, size_t len) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    std::vector<unsigned char> out(EVP_MAX_MD_SIZE);
    unsigned int out_len = 0;
    EVP_DigestInit_ex(ctx, EVP_sha1(), nullptr);
    EVP_DigestUpdate(ctx, data, len);
    EVP_DigestFinal_ex(ctx, out.data(), &out_len);
    EVP_MD_CTX_free(ctx);
    out.resize(out_len);
    return out;
}

int encryptLegacyEcb(const unsigned char* plaintext, int len, const unsigned char* key, unsigned char* out) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    int outl = 0;
    EVP_EncryptInit_ex(ctx, EVP_des_ede3_cbc(), nullptr, key, nullptr);
    EVP_EncryptUpdate(ctx, out, &outl, plaintext, len);
    EVP_CIPHER_CTX_free(ctx);
    return outl;
}
}
''',
            "requirements.txt": "pycryptodome>=3.20.0\n",
            "pom.xml": "<project><modelVersion>4.0.0</modelVersion><groupId>com.qshield</groupId><artifactId>e2e</artifactId><version>1.0.0</version></project>\n",
            "CMakeLists.txt": "cmake_minimum_required(VERSION 3.16)\nproject(e2e C CXX)\nadd_library(c_lib c/security.c c/crypto.c)\nadd_library(cpp_lib cpp/auth.cpp cpp/crypto_utils.cpp)\n",
        }
    )


def test_full_end_to_end_mixed_language_workflow(tmp_path: Path):
    settings = Settings(data_dir=tmp_path / "data")
    app = create_app(settings)

    with TestClient(app) as client:
        # 1. Health & Recipe endpoints
        health = client.get("/api/health")
        assert health.status_code == 200
        assert health.json()["ready_recipes"] >= 17

        recipes_resp = client.get("/api/recipes")
        assert recipes_resp.status_code == 200
        assert len(recipes_resp.json()) >= 17

        # 2. Upload mixed-language ZIP (no manual language/recipe selection)
        repo_zip = _build_mixed_language_test_zip()
        upload = client.post(
            "/api/migrations",
            files={"file": ("mixed-repo.zip", repo_zip, "application/zip")},
            data={"project_name": "mixed-repo", "auto_start": "false"},
        )
        assert upload.status_code == 201, upload.text
        created = upload.json()
        mig_id = created["migration_id"]
        detected_langs = {item["language"] for item in created["languages_detected"]}
        assert detected_langs == {"python", "java", "c", "cpp"}

        # 3. Execute migration synchronously
        started = client.post(f"/api/migrations/{mig_id}/start?sync=true")
        assert started.status_code == 200, started.text
        done = started.json()
        assert done["status"] in ("COMPLETED", "PARTIAL")
        assert done["migrated_zip_ready"] is True
        assert done["report_ready"] is True

        # Verify actual modified source files across all 4 languages + manifests
        diff_resp = client.get(f"/api/migrations/{mig_id}/diff")
        assert diff_resp.status_code == 200
        modified_paths = {f["file_path"] for f in diff_resp.json()["files"]}
        assert {
            "python/auth.py",
            "python/encryption.py",
            "java/AuthenticationService.java",
            "java/EncryptionService.java",
            "c/security.c",
            "c/crypto.c",
            "cpp/auth.cpp",
            "cpp/crypto_utils.cpp",
            "requirements.txt",
            "CMakeLists.txt",
        }.issubset(modified_paths)

        # Verify hardcoded key was preserved as MANUAL_REVIEW
        findings_resp = client.get(f"/api/migrations/{mig_id}/findings").json()["findings"]
        assert any(
            f["algorithm"] == "HARDCODED_KEY" and f["disposition"] == "MANUAL_REVIEW"
            for f in findings_resp
        )

        # Verify validation results include real Python & Java functional passes + post-migration scan
        checks = done["validation"]["checks"]
        assert any(
            c["stage"] == "functional" and c["language"] == "python" and c["status"] == "PASSED"
            for c in checks
        )
        assert any(
            c["stage"] == "functional" and c["language"] == "java" and c["status"] == "PASSED"
            for c in checks
        )
        assert done["validation"]["resolved_count"] >= 10

        # 4. Download migrated ZIP and inspect actual files inside
        dl_zip = client.get(f"/api/migrations/{mig_id}/download?artifact=zip")
        assert dl_zip.status_code == 200
        with zipfile.ZipFile(io.BytesIO(dl_zip.content), "r") as zf:
            names = set(zf.namelist())
            assert "python/auth.py" in names
            assert "argon2-cffi" in zf.read("requirements.txt").decode("utf-8")
            assert "OpenSSL" in zf.read("CMakeLists.txt").decode("utf-8")
            assert "PasswordHasher" in zf.read("python/auth.py").decode("utf-8")
            assert "def compute_cache_etag" in zf.read("python/auth.py").decode("utf-8")
            assert "AES/GCM/NoPadding" in zf.read("java/EncryptionService.java").decode("utf-8")
            assert "EVP_aes_256_gcm()" in zf.read("c/crypto.c").decode("utf-8")
            assert "EVP_aes_256_gcm()" in zf.read("cpp/crypto_utils.cpp").decode("utf-8")

        # 5. Verify JSON and Markdown migration reports + patch download
        rep_json = client.get(f"/api/migrations/{mig_id}/report")
        assert rep_json.status_code == 200
        assert len(rep_json.json()["recipes_applied"]) >= 10

        rep_md = client.get(f"/api/migrations/{mig_id}/report?format=markdown")
        assert rep_md.status_code == 200
        assert "QShield Cryptographic Migration Report" in rep_md.text

        patch_dl = client.get(f"/api/migrations/{mig_id}/download?artifact=patch")
        assert patch_dl.status_code == 200
        assert "--- a/python/auth.py" in patch_dl.text

        # 6. Dashboard stats reflect persisted record
        dash = client.get("/api/migrations").json()
        assert dash["stats"]["total"] == 1
