# Future QShield Integration Guide

The `qshield_migration` Python package is designed to plug directly into QShield's existing Express Gateway + FastAPI Analyzer + Celery/Redis + PostgreSQL architecture without rewriting migration logic.

## 1. Consuming External QShield Scanner Findings

Pass `FindingInput` records (from QShield's scanner/CBOM pipeline) into `MigrationOrchestrator.create_assessment(..., assessment_id=..., external_findings=...)` or `POST /api/migrations` via `external_findings_json`.

Required `FindingInput` fields:
- `finding_id`, `file_path`, `language` (`python|java|c|cpp`)
- `algorithm`, `library`, `api`, `line_number`
- `operation` (`CryptoOperation` enum), `evidence`, `confidence`, `assessment_id`

## 2. Swapping Storage Backends (SQLite -> PostgreSQL / S3)

Implement two abstract interfaces from `qshield_migration.storage.interfaces`:
- `MigrationStore`: map `create`, `get`, `update`, `transition_status`, `list_all`, `append_attempt`, `update_attempt` to QShield's SQLAlchemy PostgreSQL models with `owner_id` scoping.
- `ArtifactStorage`: back `save_upload`, `extract_to_workspace`, `package_migrated_repo`, and `get_artifact_path` with QShield's managed artifact bucket/volume.

## 3. Running Inside Celery Workers

Replace `BackgroundMigrationWorker` with a thin Celery task calling:

```python
orchestrator = MigrationOrchestrator(store=PostgresMigrationStore(db), artifacts=ManagedArtifactStorage())
orchestrator.execute_migration(migration_id)
```

## 4. Gateway Integration

Mount or proxy `/api/migrations/*` through QShield's Node/Express gateway after verifying JWT authentication and `project.owner_id` ownership checks.
