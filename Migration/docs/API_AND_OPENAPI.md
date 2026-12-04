# API & OpenAPI Reference

FastAPI serves live OpenAPI 3.1 documentation at `/docs` and `/openapi.json`.

## Endpoints

| Method | Path | Purpose |
|---|---|---|
| `GET` | `/api/health` | Service health, ready recipe count, and available host toolchains |
| `GET` | `/api/recipes` | List versioned migration recipes (optional `?language=python\|java\|c\|cpp`) |
| `POST` | `/api/migrations` | Upload repository `.zip`, extract safely, detect languages, analyze crypto contexts |
| `POST` | `/api/migrations/{id}/start` | Start migration workflow asynchronously (`?sync=true` for synchronous execution) |
| `GET` | `/api/migrations` | List migration summaries and dashboard aggregate statistics |
| `GET` | `/api/migrations/{id}` | Retrieve full `MigrationRecord` (status, findings, diffs, validation, logs, attempts) |
| `GET` | `/api/migrations/{id}/findings` | Retrieve detected languages and enriched `CryptoFinding` records |
| `GET` | `/api/migrations/{id}/diff` | Retrieve per-file before/after sources and combined unified diff |
| `GET` | `/api/migrations/{id}/report` | Retrieve structured `MigrationReport` (`?format=json` or `?format=markdown`) |
| `GET` | `/api/migrations/{id}/download` | Download artifacts (`?artifact=zip\|patch\|report\|report_md\|validation`) |
| `POST` | `/api/migrations/{id}/cancel` | Cancel an active or queued migration cleanly |
| `POST` | `/api/migrations/{id}/rollback` | Restore working workspace to pre-migration baseline snapshot |

## Example: Upload & Start via `curl`

```bash
curl -F "file=@repo.zip" -F "auto_start=false" http://127.0.0.1:8000/api/migrations
curl -X POST "http://127.0.0.1:8000/api/migrations/MIG-XXXXXXXXXX/start?sync=true"
curl -o migrated.zip "http://127.0.0.1:8000/api/migrations/MIG-XXXXXXXXXX/download?artifact=zip"
```
