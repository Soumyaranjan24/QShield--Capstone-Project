# QShield — Automated Cryptographic Migration Engine (`qshield-cryptographic-migration-engine`)

> **Developer & Continuity Handoff Guide**  
> Standalone, production-minded, AST-driven cryptographic migration engine for **Python, Java, C, and C++**.  
> Designed to run independently today and plug directly into the main QShield platform (Express Gateway, FastAPI Analyzer, Celery/Redis, PostgreSQL) without rewriting core logic.

---

## Table of Contents

1. [Project Overview & Design Philosophy](#1-project-overview--design-philosophy)
2. [Repository Structure & File-by-File Map](#2-repository-structure--file-by-file-map)
3. [End-to-End Execution Pipeline](#3-end-to-end-execution-pipeline)
4. [Core Modules & Internal Code Architecture](#4-core-modules--internal-code-architecture)
5. [Lifecycle State Machine & Data Contracts](#5-lifecycle-state-machine--data-contracts)
6. [Supported Recipes & Safety Rules](#6-supported-recipes--safety-rules)
7. [FastAPI Backend & REST / OpenAPI Endpoints](#7-fastapi-backend--rest--openapi-endpoints)
8. [React + TypeScript Frontend](#8-react--typescript-frontend)
9. [Installation, Running & Testing](#9-installation-running--testing)
10. [Continuing Development & Extending the Engine](#10-continuing-development--extending-the-engine)
11. [Integrating into Main QShield](#11-integrating-into-main-qshield)
12. [Known Limitations & Security Boundaries](#12-known-limitations--security-boundaries)

---

## 1. Project Overview & Design Philosophy

The QShield Migration Engine automates remediation of legacy or insecure cryptographic implementations in uploaded software repositories without requiring the user to manually choose a programming language, cryptographic algorithm, library, or migration recipe.

### Non-Negotiable Engineering Principles
- **Zero manual selection:** Language, library, cryptographic purpose, and recipe selection are derived automatically from source ASTs, imports/includes, and build manifests.
- **No blind regex replacement:** All analysis and transformations are anchored to Python `ast` or Tree-sitter (`tree-sitter-java`, `tree-sitter-c`, `tree-sitter-cpp`) AST byte spans.
- **Purpose-aware cryptography:**
  - `MD5` / `SHA-1` in password hashing → Argon2id (Python) or PBKDF2-HMAC-SHA256 (Java/C/C++), **never** blind SHA-256.
  - `MD5` / `SHA-1` in general integrity hashing → SHA-256.
  - `MD5` in non-security checksums (`etag`, `cache_key`, `checksum`) → preserved untouched (`NOT_APPLICABLE`).
  - `random` / `java.util.Random` / `rand()` in tokens/keys/OTPs → `secrets` / `SecureRandom` / `RAND_bytes`; simulation/game usage preserved untouched.
  - `DES` / `3DES` / `AES-ECB` → AES-GCM with fresh 12-byte CSPRNG IV/nonce, 128-bit authentication tag verification, and versioned `QSH1` framing.
  - Hardcoded keys, weak TLS settings, and ambiguous/unknown contexts → isolated as `MANUAL_REVIEW` (never auto-rotated).
- **Untrusted code isolation:** Original ZIP archives are preserved untouched; transformations run inside isolated workspaces; validation commands run in sanitized subprocess environments with host credentials stripped.

---

## 2. Repository Structure & File-by-File Map

```text
Migration Engine/
├── .gitignore                          # Excludes .venv, node_modules, dist, runtime SQLite DBs, ZIPs
├── README.md                           # This continuity & architecture manual
├── docs/                               # Focused topic guides
│   ├── ARCHITECTURE.md
│   ├── API_AND_OPENAPI.md
│   ├── RECIPES.md
│   ├── QSHIELD_INTEGRATION_GUIDE.md
│   └── IMPLEMENTATION_STATUS_AND_LIMITATIONS.md
├── backend/
│   ├── pyproject.toml                  # Package metadata (`qshield-cryptographic-migration-engine`) & pytest config
│   ├── requirements.txt                # Python dependencies
│   ├── app/                            # Thin FastAPI HTTP wrapper (standalone delivery layer)
│   │   ├── __init__.py
│   │   ├── config.py                   # Pydantic Settings (`QSHIELD_*` env vars, local defaults)
│   │   ├── main.py                     # FastAPI factory (`create_app`), CORS, static `frontend/dist` mount, lifespan
│   │   └── routes/
│   │       ├── __init__.py
│   │       └── migrations.py           # All `/api/*` REST endpoints
│   ├── qshield_migration/              # Framework-independent core migration engine package
│   │   ├── __init__.py
│   │   ├── schemas/                    # Shared Pydantic v2 schemas & enums
│   │   │   ├── __init__.py
│   │   │   ├── enums.py                # Language, CryptoOperation, MigrationLifecycle, ValidationStatus, etc.
│   │   │   ├── recipes.py              # RecipeSpec, DependencyChangeSpec, RecipeTestCaseSpec
│   │   │   └── contracts.py            # FindingInput, CryptoFinding, MigrationRecord, MigrationReport, etc.
│   │   ├── storage/                    # Persistence & isolated workspace/artifact management
│   │   │   ├── __init__.py
│   │   │   ├── interfaces.py           # Abstract MigrationStore & ArtifactStorage (for PostgreSQL/S3 swap)
│   │   │   ├── sqlite_store.py         # Thread-safe SQLite store (WAL mode + lifecycle transition checks)
│   │   │   └── artifact_store.py       # Secure ZIP extraction, baseline snapshots, rollback, ZIP packaging
│   │   ├── detection/                  # Multi-signal language & manifest detection
│   │   │   ├── __init__.py
│   │   │   ├── manifest_parser.py      # Parsers for requirements.txt, pyproject.toml, pom.xml, gradle, CMake, vcpkg
│   │   │   └── language_detector.py    # Python/Java/C/C++ detector + `.h` C vs C++ disambiguation
│   │   ├── analysis/                   # Purpose-aware AST cryptographic analyzers
│   │   │   ├── __init__.py             # MultiLanguageCryptoAnalyzer dispatcher
│   │   │   ├── base.py                 # CryptoAnalyzer ABC
│   │   │   ├── context_classifier.py   # Identifier tokenization & operation classification
│   │   │   ├── python_analyzer.py      # Python stdlib `ast` visitor with import-alias tracking
│   │   │   ├── java_analyzer.py        # Tree-sitter Java AST analyzer
│   │   │   └── c_cpp_analyzer.py       # Tree-sitter C and C++ AST analyzers
│   │   ├── recipes/                    # Versioned migration recipe registry
│   │   │   ├── __init__.py
│   │   │   ├── registry.py             # RecipeRegistry loader and automatic finding matcher
│   │   │   └── catalog/
│   │   │       └── recipes.yaml        # Declarative versioned YAML catalog of 17 READY recipes
│   │   ├── adapters/                   # AST-anchored code transformers + manifest updater
│   │   │   ├── __init__.py             # `get_adapter(language)` factory
│   │   │   ├── base.py                 # ByteSpanEdit, FileTransformationResult, `apply_byte_edits` conflict guard
│   │   │   ├── python_adapter.py       # Python AST span rewriter + import/helper injector
│   │   │   ├── java_adapter.py         # Java Tree-sitter span rewriter + PBKDF2/AES-GCM helpers
│   │   │   ├── c_cpp_adapter.py        # C & C++ Tree-sitter span rewriters + OpenSSL/RAII helpers
│   │   │   └── manifest_updater.py     # Updates requirements.txt and CMakeLists.txt safely
│   │   ├── validation/                 # 6-stage isolated validation engine
│   │   │   ├── __init__.py
│   │   │   ├── sandbox.py              # `build_sanitized_env`, `run_isolated_command`
│   │   │   ├── security_checks.py      # Cryptographic parameter verification on migrated files
│   │   │   └── engine.py               # `ValidationEngine` orchestrating Stages 1–6
│   │   ├── ai/                         # Optional non-authoritative local Ollama advisor
│   │   │   ├── __init__.py
│   │   │   └── ollama_client.py        # `LocalOllamaAssistant` (strictly opt-in for MANUAL_REVIEW notes)
│   │   ├── reporting/                  # Diffs & structured migration reports
│   │   │   ├── __init__.py
│   │   │   ├── diff_engine.py          # `build_file_diff`, `combine_unified_patches`
│   │   │   └── report_generator.py     # `build_migration_report`, `render_markdown_report`
│   │   └── orchestrator/               # Central workflow coordinator & async worker
│   │       ├── __init__.py
│   │       ├── engine.py               # `MigrationOrchestrator`
│   │       └── worker.py               # `BackgroundMigrationWorker` (ThreadPoolExecutor)
│   └── tests/                          # Self-contained pytest test suite
│       ├── conftest.py                 # `make_zip_bytes`, `zip_directory` helpers
│       ├── test_detection_and_context.py
│       ├── test_recipes_and_adapters.py
│       ├── test_security_and_orchestrator.py
│       └── test_api_and_e2e.py
└── frontend/                           # React 18 + TypeScript + Vite UI
    ├── package.json
    ├── vite.config.ts                  # Dev proxy `/api` -> `http://127.0.0.1:8000`
    ├── tsconfig.json
    ├── index.html
    └── src/
        ├── main.tsx
        ├── styles.css                  # Clean light/slate cybersecurity theme
        ├── App.tsx                     # Dashboard, Upload, Workspace (5 tabs), History, Recipes
        ├── types/migration.ts          # TypeScript interfaces mirroring backend Pydantic schemas
        ├── api/client.ts               # XHR upload progress + typed fetch wrapper
        └── components/
            ├── StatusBadge.tsx
            └── DiffViewer.tsx          # Unified & side-by-side diff viewer
```

---

## 3. End-to-End Execution Pipeline

`MigrationOrchestrator` (`backend/qshield_migration/orchestrator/engine.py`) implements the two-phase workflow:

### Phase A: Assessment (`create_assessment`)
1. **Archive Save (`LocalArtifactStorage.save_upload`):** Validates non-empty `.zip` ≤ 50 MB, computes SHA-256, writes untouched `uploads/<id>/original.zip`.
2. **Secure Extraction (`LocalArtifactStorage.extract_to_workspace`):** Rejects `..` path traversal, absolute/drive paths, Unix symlinks (`stat.S_IFLNK`), files > 20 MB, > 5,000 entries, or > 150 MB total uncompressed size. Extracts into `workspaces/<id>/working/` and mirrors an immutable `workspaces/<id>/baseline/` snapshot.
3. **Language Detection (`LanguageDetector.detect`):** Classifies `.py`, `.java`, `.c`, `.cpp/.cc/.cxx/.hpp/.hh/.hxx`, disambiguates `.h` headers between C and C++ using sibling source stems and C++ syntax markers, parses manifests, and checks AST parseability.
4. **AST Context Analysis (`MultiLanguageCryptoAnalyzer.analyze_repository`):** Unless external `FindingInput` records were supplied, analyzes every detected source file and creates enriched `CryptoFinding` items.
5. **Recipe Classification (`_classify_findings`):** Marks non-security findings `NOT_APPLICABLE`, matches supported insecure findings to `READY` recipes (`ELIGIBLE`), and isolates hardcoded keys, TLS configs, and unknown contexts as `MANUAL_REVIEW`.
6. **Persist (`SQLiteMigrationStore.create`):** Saves the `MigrationRecord` in `PENDING` state.

### Phase B: Execution (`execute_migration`)
1. **Idempotency & Retry Safety:** Rejects duplicate runs if already in `ANALYZING`/`TRANSFORMING`/`VALIDATING`/`PACKAGING`. On retry from a terminal/rolled-back state, restores `baseline/` first and appends a new `MigrationAttemptRecord`.
2. **`QUEUED` → `ANALYZING`:** Re-runs detection and classification cleanly; optionally fetches non-authoritative `LocalOllamaAssistant` advisory notes for `MANUAL_REVIEW` items if both `use_ai_assistance` and `ai_disclosure_accepted` are `True`. If zero findings are `ELIGIBLE`, packages artifacts and ends in `MANUAL_REVIEW`.
3. **`TRANSFORMING`:** Groups `ELIGIBLE` findings by file, runs each file's `BaseLanguageAdapter` (`PythonAdapter`, `JavaAdapter`, `CAdapter`, `CppAdapter`), updates manifests (`ManifestUpdater`), and generates `FileDiffRecord`s. A failure in one file marks only that file's findings `FAILED` without blocking independent files.
4. **`VALIDATING`:** Runs `ValidationEngine.validate` across 6 stages:
   - `structural`: verifies modified files exist and are non-empty.
   - `syntax`: Python `ast.parse` + `py_compile`, Java `javac -d <isolated>`, C/C++ Tree-sitter AST parse + optional `gcc`/`g++ -fsyntax-only`.
   - `dependency`: verifies manifest changes and runtime availability of `argon2` / `PyCryptodome` / stdlib modules.
   - `functional`: executes isolated Python & Java cryptographic roundtrip/tamper/password harnesses + any repo `test_*.py` via `pytest`.
   - `security`: runs `verify_migrated_security_properties` (verifies 12-byte CSPRNG IVs, GCM tags, 210k PBKDF2/Argon2id parameters, constant-time equality, `RAND_bytes(...) != 1` checks, cleanup calls).
   - `post_scan`: re-runs `MultiLanguageCryptoAnalyzer` on `working/` and classifies each original finding as `RESOLVED`, `REMAINING`, `MANUAL_REVIEW`, `NOT_VERIFIED`, or `NEW`.
5. **`PACKAGING` → Final Status:** Writes `migrated_repo.zip`, `unified_patch.diff`, `validation_report.json`, `migration_report.json`, and `migration_report.md`, and transitions to `COMPLETED`, `PARTIAL`, or `FAILED`.

---

## 4. Core Modules & Internal Code Architecture

### Byte-Span AST Editing (`adapters/base.py`)
All four language adapters generate `ByteSpanEdit(start_byte, end_byte, replacement, finding_id, recipe_id)` objects anchored to exact AST node byte offsets (`ast` line/col UTF-8 offsets in Python; Tree-sitter `node.start_byte`/`node.end_byte` in Java, C, and C++).  
`apply_byte_edits` sorts edits ascending to detect and reject overlapping spans as conflicts, then applies accepted edits from back to front so earlier byte offsets never shift. Every adapter re-parses the transformed output with its AST parser before accepting the result.

### Context Classifier (`analysis/context_classifier.py`)
`_normalize_identifiers` splits both `snake_case` and `camelCase` identifiers into space-separated tokens so context regexes accurately match symbols like `hash_user_password`, `compute_cache_etag`, `generateSessionToken`, and `hash_document_integrity`.

### Isolated Subprocess Runner (`validation/sandbox.py`)
`build_sanitized_env()` builds a clean environment containing only OS path/runtime variables (`PATH`, `SYSTEMROOT`, `JAVA_HOME`, etc.) plus `PYTHONDONTWRITEBYTECODE=1` and `PYTHONNOUSERSITE=1`—never leaking host API keys or user credentials. `run_isolated_command()` runs commands inside a fresh `tempfile.TemporaryDirectory` with strict timeouts (`15s`–`25s`).

---

## 5. Lifecycle State Machine & Data Contracts

### Migration Lifecycle (`MigrationLifecycle`)
```text
PENDING ──► QUEUED ──► ANALYZING ──► TRANSFORMING ──► VALIDATING ──► PACKAGING ──► COMPLETED / PARTIAL
   │          │            │               │               │
   └──────────┴────────────┴───────────────┴───────────────┴──► CANCELLED / FAILED / MANUAL_REVIEW
```
Transitions are strictly enforced by `SQLiteMigrationStore.transition_status` via `ALLOWED_LIFECYCLE_TRANSITIONS` in `schemas/enums.py`. Terminal states (`COMPLETED`, `PARTIAL`, `FAILED`, `CANCELLED`, `MANUAL_REVIEW`) can transition back to `QUEUED` for retries.

### Finding Dispositions (`FindingDisposition`)
- `ELIGIBLE`: Matched to a `READY` recipe.
- `TRANSFORMED`: AST transformation applied cleanly.
- `FAILED`: Transformation or syntax check failed for that finding.
- `MANUAL_REVIEW`: Hardcoded key, TLS config, unknown context, or unsupported pattern.
- `NOT_APPLICABLE`: Verified non-security usage (checksum / simulation).

---

## 6. Supported Recipes & Safety Rules

All 17 recipes live in `backend/qshield_migration/recipes/catalog/recipes.yaml` and are loaded by `RecipeRegistry`:

| Language | Recipe ID | Original Pattern | Replacement |
|---|---|---|---|
| Python | `PY-PASSWORD-MD5-001` | `hashlib.md5`/`sha1` (password) | `argon2.PasswordHasher` + legacy MD5/SHA-1 verify + `argon2-cffi` in `requirements.txt` |
| Python | `PY-HASH-SHA256-001` | `hashlib.md5`/`sha1`/`new` (integrity) | `hashlib.sha256` |
| Python | `PY-CIPHER-AESGCM-001` | `DES` / `DES3` / `AES.MODE_ECB` | `AES.MODE_GCM` (`QSH1` + 12B nonce + 16B tag) |
| Python | `PY-RANDOM-SECRETS-001` | `random.*` (security context) | `secrets.randbelow` / `choice` / `token_bytes` / `randbits` |
| Java | `JAVA-PASSWORD-PBKDF2-001` | `MessageDigest` MD5/SHA-1 (password) | `PBKDF2WithHmacSHA256` (210k iters, 16B salt, constant-time + legacy verify) |
| Java | `JAVA-HASH-SHA256-001` | `MessageDigest` MD5/SHA-1 (integrity) | `MessageDigest.getInstance("SHA-256")` |
| Java | `JAVA-CIPHER-AESGCM-001` | `Cipher` DES/3DES/AES-ECB | `AES/GCM/NoPadding` (`QSH1` + 12B `SecureRandom` IV + 128-bit `GCMParameterSpec`) |
| Java | `JAVA-RANDOM-SECURE-001` | `new java.util.Random()` (security) | `java.security.SecureRandom` |
| Java | `JAVA-SIGN-SHA256-001` | `Signature` `MD5withRSA`/`SHA1withRSA` | `Signature.getInstance("SHA256withRSA")` |
| C | `C-PASSWORD-PBKDF2-001` | `MD5`/`SHA1`/`EVP_md5`/`EVP_sha1` (password) | `PKCS5_PBKDF2_HMAC(..., EVP_sha256(), 210000)` + `RAND_bytes` salt |
| C | `C-HASH-EVP-SHA256-001` | `EVP_md5`/`EVP_sha1`/`MD5`/`SHA1` (integrity) | `EVP_sha256()` / `EVP_Digest` |
| C | `C-CIPHER-AESGCM-001` | `EVP_des_*` / `EVP_aes_*_ecb` | `EVP_aes_256_gcm()` + GCM encrypt helper (`EVP_CIPHER_CTX_free`) |
| C | `C-RANDOM-OPENSSL-001` | `rand()` (security context) | `qshield_secure_rand_int()` using `RAND_bytes` |
| C++ | `CPP-PASSWORD-PBKDF2-001` | `MD5`/`SHA1`/`EVP_md5`/`EVP_sha1` (password) | `qshield::hash_password_pbkdf2` (`PKCS5_PBKDF2_HMAC` + `EVP_sha256()`) |
| C++ | `CPP-HASH-EVP-SHA256-001` | `EVP_md5`/`EVP_sha1`/`MD5`/`SHA1` (integrity) | `EVP_sha256()` / RAII `EVP_MD_CTX` |
| C++ | `CPP-CIPHER-AESGCM-001` | `EVP_des_*` / `EVP_aes_*_ecb` | `EVP_aes_256_gcm()` + RAII `std::unique_ptr<EVP_CIPHER_CTX, ...>` GCM helper |
| C++ | `CPP-RANDOM-OPENSSL-001` | `rand()` (security context) | `qshield::secure_random_uint32()` (`RAND_bytes` + exception check) |

---

## 7. FastAPI Backend & REST / OpenAPI Endpoints

OpenAPI interactive docs are served at `http://127.0.0.1:8000/docs` and `/openapi.json`.

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/health` | Service status, ready recipe count, and available host toolchains (`python`, `javac`, `gcc`, `g++`) |
| `GET` | `/api/recipes` | List versioned recipes (optional `?language=python\|java\|c\|cpp`) |
| `POST` | `/api/migrations` | Multipart `.zip` upload (+ optional `project_name`, `assessment_id`, `external_findings_json`, `auto_start`) |
| `POST` | `/api/migrations/{id}/start` | Execute migration (`?sync=true` for blocking, default async worker; `use_ai_assistance`, `ai_disclosure_accepted`) |
| `GET` | `/api/migrations` | List migration summaries + dashboard counts (`total`, `completed`, `partial`, `failed`, `manual_review`, `in_progress`) |
| `GET` | `/api/migrations/{id}` | Full `MigrationRecord` (languages, findings, diffs, dependency updates, validation, attempts, logs) |
| `GET` | `/api/migrations/{id}/findings` | Detected languages and classified `CryptoFinding` items |
| `GET` | `/api/migrations/{id}/diff` | Per-file before/after sources and combined unified diff |
| `GET` | `/api/migrations/{id}/report` | Structured `MigrationReport` (`?format=json` or `?format=markdown`) |
| `GET` | `/api/migrations/{id}/download` | Download `?artifact=zip\|patch\|report\|report_md\|validation` |
| `POST` | `/api/migrations/{id}/cancel` | Request safe cancellation between pipeline stages |
| `POST` | `/api/migrations/{id}/rollback` | Restore `working/` files from immutable `baseline/` snapshot |

---

## 8. React + TypeScript Frontend

Built in `frontend/src/` using React 18, TypeScript, Vite, and `lucide-react`:
- **Dashboard:** Live aggregate metrics and recent migration history table.
- **Upload Repository:** Drag-and-drop `.zip` upload with real `XMLHttpRequest` progress bar and zero manual language/algorithm inputs.
- **Active Migration Workspace (5 Tabs):**
  1. **Analysis:** Auto-detected languages, confidence scores, manifests, detected libraries, and classified findings + optional local Ollama opt-in checkbox.
  2. **Execution & Logs:** Real backend pipeline stage pills and streaming execution log (polls `/api/migrations/{id}` every 1s while active).
  3. **Results & Diffs:** 6-stage validation summary table, dependency manifest updates, and interactive `DiffViewer` (Unified & Side-by-Side modes).
  4. **Manual Review:** Isolated findings requiring human security review with explanations.
  5. **Downloads & Report:** One-click downloads for migrated ZIP, unified `.diff`, JSON/Markdown reports, and validation JSON.
- **Migration History & Recipe Registry:** Browsable attempt history and live `READY` recipe catalog.

---

## 9. Installation, Running & Testing

### Prerequisites
- Python 3.11+ (tested on Python 3.13.6)
- Node.js 18+ & npm (tested on Node v22.14.0)
- JDK 17+ (`javac` & `java` on `PATH` for Java compilation and functional validation)
- Optional: `gcc`/`g++` + OpenSSL dev headers (`libssl-dev`) for native C/C++ compiler syntax checks

### Setup

```powershell
# 1. Backend virtualenv & dependencies
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r backend\requirements.txt

# 2. Frontend dependencies & production bundle
cd frontend
npm install
npm run build
```

### Run (Single-Server Mode via FastAPI)
FastAPI automatically serves the compiled `frontend/dist` bundle at `/` when present:

```powershell
cd backend
..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```
Open **`http://127.0.0.1:8000/`** (or **`http://127.0.0.1:8000/docs`** for Swagger UI).

### Run (Development Hot-Reload Mode)
- Terminal 1: `cd backend && ..\.venv\Scripts\python.exe -m uvicorn app.main:app --host 127.0.0.1 --port 8000`
- Terminal 2: `cd frontend && npm run dev` → Open **`http://localhost:5173/`**

### Configuration (Optional `.env`)
No `.env` file or API key is required. Optional overrides use the `QSHIELD_` prefix in `backend/app/config.py`:
- `QSHIELD_DATA_DIR` (default: `backend/data`)
- `QSHIELD_DB_PATH` (default: `backend/data/qshield_migrations.db`)
- `QSHIELD_OLLAMA_URL` / `QSHIELD_OLLAMA_MODEL` (default: `http://localhost:11434`, `llama3.2`)
- `QSHIELD_MAX_WORKERS` (default: `4`)
- `QSHIELD_CORS_ORIGINS` (default: `["http://localhost:5173", "http://127.0.0.1:5173"]`)

### Run Automated Tests

```powershell
cd backend
..\.venv\Scripts\python.exe -m pytest -v
```

---

## 10. Continuing Development & Extending the Engine

### Adding a New Migration Recipe
1. Add the recipe metadata entry to `backend/qshield_migration/recipes/catalog/recipes.yaml` (initially `IMPLEMENTED` / `TESTED` until verified).
2. Ensure the relevant `CryptoAnalyzer` emits the matching `algorithm`, `api`, and `CryptoOperation`.
3. Add deterministic matching in `RecipeRegistry.match_finding` (`backend/qshield_migration/recipes/registry.py`).
4. Implement AST-anchored span replacement in the target `BaseLanguageAdapter` (`backend/qshield_migration/adapters/`).
5. Add security assertions in `verify_migrated_security_properties` (`backend/qshield_migration/validation/security_checks.py`) and functional validation in `ValidationEngine._stage_functional` (`backend/qshield_migration/validation/engine.py`).
6. Add positive + negative + syntax/functional tests in `backend/tests/test_recipes_and_adapters.py` before setting `status: READY`.

### Adding a New Programming Language
1. Add the enum value to `Language` (`schemas/enums.py`).
2. Add extension/AST/manifest detection in `LanguageDetector` (`detection/language_detector.py`).
3. Implement a `CryptoAnalyzer` subclass in `analysis/` and register it in `MultiLanguageCryptoAnalyzer`.
4. Implement a `BaseLanguageAdapter` subclass in `adapters/` and register it in `get_adapter`.
5. Add syntax/compile/functional checks in `ValidationEngine`.

---

## 11. Integrating into Main QShield

The `qshield_migration` package is decoupled from FastAPI, SQLite, and local filesystem paths:
1. **External Scanner Integration:** Pass QShield's existing CBOM/scanner findings directly into `MigrationOrchestrator.create_assessment(..., assessment_id=..., external_findings=...)` using the `FindingInput` Pydantic schema (`schemas/contracts.py`).
2. **PostgreSQL & Object Storage:** Implement `MigrationStore` and `ArtifactStorage` (`storage/interfaces.py`) backed by QShield's SQLAlchemy PostgreSQL models (with `owner_id` scoping) and managed S3/volume storage.
3. **Celery Workers:** Replace `BackgroundMigrationWorker` with a Celery task invoking `MigrationOrchestrator.execute_migration(migration_id)`.
4. **Express Gateway:** Proxy `/api/migrations/*` behind QShield's JWT auth and project ownership middleware.

---

## 12. Known Limitations & Security Boundaries

1. **C/C++ Native Compiler Validation on Windows Hosts without OpenSSL Headers:** If `gcc`/`g++` cannot locate `<openssl/evp.h>` / `<openssl/rand.h>` or cannot execute inside a restricted sandbox, native compilation validation is reported honestly as `NOT_RUN` while Tree-sitter AST syntax checks, security parameter checks, and post-migration rescans execute normally. Running inside Linux/Docker with `gcc`/`clang` and `libssl-dev` enables native C/C++ compile checks automatically.
2. **Legacy Ciphertext & Password Transition:** Migrated encryption wraps outputs in a `QSH1` AES-GCM envelope; previously persisted DES/3DES/ECB ciphertexts require batch re-encryption or legacy decryption keys. Migrated password verification preserves legacy MD5/SHA-1 verification compatibility for rehash-on-login transitions.
3. **Hardcoded Keys & Ambiguous Contexts:** Intentionally isolated as `MANUAL_REVIEW`; the engine never invents production secrets or silently rotates keys.
