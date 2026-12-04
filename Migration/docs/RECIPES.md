# Versioned Migration Recipe Catalog

All recipes are stored in `backend/qshield_migration/recipes/catalog/recipes.yaml` and validated via `RecipeSpec`.

## Python Recipes
- `PY-PASSWORD-MD5-001` (`hashlib.md5`/`sha1` password context -> `argon2.PasswordHasher` Argon2id + legacy verify helper + `requirements.txt` update)
- `PY-HASH-SHA256-001` (`hashlib.md5`/`sha1` general integrity hashing -> `hashlib.sha256`)
- `PY-CIPHER-AESGCM-001` (`Crypto.Cipher.DES`/`DES3`/`AES.MODE_ECB` -> `AES.MODE_GCM` with 12-byte CSPRNG nonce, 16-byte tag verification, `QSH1` versioned envelope)
- `PY-RANDOM-SECRETS-001` (security-sensitive `random.*` -> `secrets.*`)

## Java Recipes
- `JAVA-PASSWORD-PBKDF2-001` (`MessageDigest` MD5/SHA-1 password context -> `PBKDF2WithHmacSHA256`, 16-byte `SecureRandom` salt, 210,000 iterations, constant-time verification + legacy fallback)
- `JAVA-HASH-SHA256-001` (`MessageDigest` MD5/SHA-1 general hashing -> `SHA-256`)
- `JAVA-CIPHER-AESGCM-001` (`Cipher` DES/3DES/AES-ECB -> `AES/GCM/NoPadding`, 12-byte `SecureRandom` IV, 128-bit `GCMParameterSpec`, `QSH1` envelope)
- `JAVA-RANDOM-SECURE-001` (security-sensitive `java.util.Random` -> `java.security.SecureRandom`)
- `JAVA-SIGN-SHA256-001` (`Signature` `MD5withRSA`/`SHA1withRSA` -> `SHA256withRSA`)

## C Recipes
- `C-PASSWORD-PBKDF2-001` (OpenSSL MD5/SHA-1 password context -> `PKCS5_PBKDF2_HMAC` + `EVP_sha256()` + 16-byte `RAND_bytes` salt)
- `C-HASH-EVP-SHA256-001` (`EVP_md5`/`EVP_sha1`/`MD5`/`SHA1` general hashing -> `EVP_sha256` / `EVP_Digest`)
- `C-CIPHER-AESGCM-001` (`EVP_des_*`/`EVP_aes_*_ecb` -> `EVP_aes_256_gcm()` + authenticated GCM helper with 12-byte `RAND_bytes` IV & 16-byte tag)
- `C-RANDOM-OPENSSL-001` (security-sensitive `rand()` -> `RAND_bytes` with return-status check)

## C++ Recipes
- `CPP-PASSWORD-PBKDF2-001` (MD5/SHA-1 password context -> `qshield::hash_password_pbkdf2` using `PKCS5_PBKDF2_HMAC` + `EVP_sha256()`)
- `CPP-HASH-EVP-SHA256-001` (`EVP_md5`/`EVP_sha1`/`MD5`/`SHA1` -> `EVP_sha256` / RAII SHA-256)
- `CPP-CIPHER-AESGCM-001` (`EVP_des_*`/`EVP_aes_*_ecb` -> `EVP_aes_256_gcm()` + RAII `std::unique_ptr<EVP_CIPHER_CTX, ...>` GCM helper)
- `CPP-RANDOM-OPENSSL-001` (security-sensitive `rand()` -> `qshield::secure_random_uint32()` backed by `RAND_bytes`)
