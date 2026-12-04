# Architecture — QShield Cryptographic Migration Engine

## Service & Package Boundaries

The migration engine is split into two cleanly decoupled layers:

1. **Reusable Core Package (`backend/qshield_migration/`)** — Framework-independent Python package suitable for direct import into QShield's FastAPI/Celery backend later:
   - `schemas/` — Shared Pydantic v2 contracts (`FindingInput`, `CryptoFinding`, `MigrationRecord`, `MigrationReport`, `RecipeSpec`, `ValidationSummary`).
   - `storage/` — Abstract `MigrationStore` and `ArtifactStorage` interfaces + local `SQLiteMigrationStore` and `LocalArtifactStorage`.
   - `detection/` — Multi-signal `LanguageDetector` and `manifest_parser` (`requirements.txt`, `pyproject.toml`, `pom.xml`, `build.gradle`, `CMakeLists.txt`, `vcpkg.json`).
   - `analysis/` — Purpose-aware AST analyzers (`PythonCryptoAnalyzer`, `JavaCryptoAnalyzer`, `CCryptoAnalyzer`, `CppCryptoAnalyzer`, `context_classifier`).
   - `recipes/` — Versioned YAML catalog (`recipes.yaml`) and `RecipeRegistry` deterministic matcher.
   - `adapters/` — AST transformation adapters (`PythonAdapter`, `JavaAdapter`, `CAdapter`, `CppAdapter`, `ManifestUpdater`).
   - `validation/` — 6-stage `ValidationEngine`, sanitized subprocess `sandbox`, and `security_checks`.
   - `reporting/` — Unified diff builder (`diff_engine`) and JSON/Markdown report generator (`report_generator`).
   - `ai/` — Optional local Ollama advisory client (`LocalOllamaAssistant`) strictly restricted to non-authoritative `MANUAL_REVIEW` explanations.
   - `orchestrator/` — `MigrationOrchestrator` and `BackgroundMigrationWorker`.

2. **Standalone Delivery Layer**
   - `backend/app/` — Thin FastAPI HTTP wrapper exposing REST + OpenAPI endpoints.
   - `frontend/` — React + TypeScript + Vite cybersecurity UI connected to `/api`.

## Central Orchestration Workflow

`Detect -> Understand -> Match -> Transform -> Validate -> Package -> Report`

1. Secure ZIP validation & isolated extraction (`working/` + immutable `baseline/`).
2. Automatic multi-language detection & manifest inspection.
3. AST context analysis (or external `FindingInput` ingestion).
4. Deterministic recipe matching (`ELIGIBLE`, `MANUAL_REVIEW`, `NOT_APPLICABLE`).
5. Per-file AST transformation + conflict detection + manifest updates.
6. 6-stage isolated validation & post-migration AST rescanning.
7. Artifact packaging (`migrated_repo.zip`, `unified_patch.diff`, `migration_report.json`, `migration_report.md`, `validation_report.json`).
