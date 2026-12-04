# Implementation Status & Known Limitations

## Implemented & Verified Capabilities

- **Automatic Language Detection:** Multi-signal detection across Python, Java, C, and C++ (extensions, AST parsing, manifests, imports/includes, `.h` disambiguation).
- **Context-Aware AST Analysis:** Python `ast` + Tree-sitter Java/C/C++ analyzers distinguish password hashing, general integrity hashing, non-security checksums, symmetric ciphers/modes, security-sensitive PRNGs vs. simulations, signatures, and hardcoded keys.
- **Versioned Recipe Registry:** 17 deterministic recipes across Python, Java, C, and C++.
- **AST Transformation Adapters:** All 4 adapters modify real source files, track byte-span conflicts, update `requirements.txt` and `CMakeLists.txt`, and generate unified diffs.
- **Validation Engine:**
  - Python: AST syntax, `py_compile`, dependency availability, isolated Argon2id & AES-GCM functional execution, security parameter checks, and post-migration AST rescanning — **fully executed and passing**.
  - Java: Tree-sitter AST, real `javac` compilation, isolated PBKDF2 & AES/GCM/NoPadding execution via `java`, security parameter checks, and post-migration AST rescanning — **fully executed and passing**.
  - C & C++: Tree-sitter AST syntax verification, security parameter verification, `CMakeLists.txt` OpenSSL linking updates, and post-migration AST rescanning — **passing**.
- **Standalone Backend & Frontend:** FastAPI + SQLite + React/TypeScript/Vite UI with upload, progress, diff viewer, manual review queue, rollback, history, and ZIP/report/patch downloads.

## Known Limitations & Environment Constraints

1. **C/C++ Native Compiler Validation on Host:** In this environment, host OpenSSL development headers (`<openssl/evp.h>`, `<openssl/rand.h>`) are not installed and MinGW GCC 6.3.0 encounters sandbox DLL relocation errors. Therefore, C/C++ compiler syntax/link checks record `NOT_RUN` (honestly reported) while Tree-sitter AST parsing and security parameter checks execute and pass. Running in a Linux/Docker environment with `gcc`/`clang` and `libssl-dev` enables full C/C++ compilation validation automatically.
2. **Legacy Ciphertext & Password Transition:** Migrated encryption uses a `QSH1` AES-GCM envelope; pre-existing legacy DES/3DES/ECB ciphertexts require explicit batch re-encryption using legacy keys. Password verification retains legacy MD5/SHA-1 comparison compatibility to avoid breaking existing user accounts before rehash-on-login.
3. **Hardcoded Keys & Unknown Contexts:** Intentionally routed to `MANUAL_REVIEW` and never auto-rotated.
4. **C/C++ One-Shot Calls & Complex Wrapper Abstractions:** Custom multi-file project crypto wrappers or non-standard C buffer ownership patterns that do not match the AST signatures are flagged for `MANUAL_REVIEW` or reported cleanly without unsafe rewrites.
