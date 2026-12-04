"""FastAPI routes for automated cryptographic migration workflows."""

from __future__ import annotations

import json
import shutil
import sys
from pathlib import Path

from fastapi import APIRouter, File, Form, HTTPException, Query, Request, UploadFile
from fastapi.responses import FileResponse, PlainTextResponse

from qshield_migration.orchestrator import BackgroundMigrationWorker, MigrationOrchestrator
from qshield_migration.recipes import RecipeRegistry
from qshield_migration.reporting import combine_unified_patches
from qshield_migration.schemas import (
    FindingInput,
    Language,
    MigrationLifecycle,
    MigrationRecord,
    MigrationReport,
    MigrationSummaryItem,
    RecipeSpec,
    RollbackResponse,
)
from qshield_migration.storage import InvalidLifecycleTransitionError, UnsafeArchiveError

router = APIRouter(prefix="/api", tags=["migrations"])


def _deps(request: Request) -> tuple[MigrationOrchestrator, BackgroundMigrationWorker, RecipeRegistry]:
    return (
        request.app.state.orchestrator,
        request.app.state.worker,
        request.app.state.registry,
    )


@router.get("/health")
def health_check(request: Request) -> dict:
    _, _, registry = _deps(request)
    return {
        "status": "ok",
        "service": "qshield-cryptographic-migration-engine",
        "version": "1.0.0",
        "ready_recipes": len([r for r in registry.list_recipes() if r.status.value == "READY"]),
        "total_recipes": len(registry.list_recipes()),
        "supported_languages": [Language.PYTHON.value, Language.JAVA.value, Language.C.value, Language.CPP.value],
        "toolchains": {
            "python": sys.executable,
            "javac": shutil.which("javac"),
            "gcc": shutil.which("gcc"),
            "g++": shutil.which("g++"),
        },
    }


@router.get("/recipes", response_model=list[RecipeSpec])
def list_recipes(
    request: Request,
    language: Language | None = None,
) -> list[RecipeSpec]:
    _, _, registry = _deps(request)
    return registry.list_recipes(language=language)


@router.post("/migrations", response_model=MigrationRecord, status_code=201)
async def create_migration(
    request: Request,
    file: UploadFile = File(...),
    assessment_id: str | None = Form(default=None),
    project_name: str | None = Form(default=None),
    external_findings_json: str | None = Form(default=None),
    auto_start: bool = Form(default=False),
    use_ai_assistance: bool = Form(default=False),
    ai_disclosure_accepted: bool = Form(default=False),
) -> MigrationRecord:
    orchestrator, worker, _ = _deps(request)
    content = await file.read()

    ext_findings: list[FindingInput] | None = None
    if external_findings_json:
        try:
            raw = json.loads(external_findings_json)
            ext_findings = [FindingInput.model_validate(item) for item in raw]
        except Exception as exc:
            raise HTTPException(status_code=422, detail=f"Invalid external_findings_json: {exc}") from exc

    try:
        record = orchestrator.create_assessment(
            filename=file.filename or "repository.zip",
            archive_bytes=content,
            project_name=project_name,
            assessment_id=assessment_id,
            external_findings=ext_findings,
        )
    except UnsafeArchiveError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc

    if auto_start:
        worker.submit(
            record.migration_id,
            use_ai_assistance=use_ai_assistance,
            ai_disclosure_accepted=ai_disclosure_accepted,
        )
        refreshed = orchestrator.store.get(record.migration_id)
        return refreshed or record
    return record


@router.post("/migrations/{migration_id}/start", response_model=MigrationRecord)
def start_migration(
    request: Request,
    migration_id: str,
    sync: bool = Query(default=False, description="Run synchronously when true (useful in tests)"),
    use_ai_assistance: bool = Query(default=False),
    ai_disclosure_accepted: bool = Query(default=False),
) -> MigrationRecord:
    orchestrator, worker, _ = _deps(request)
    rec = orchestrator.store.get(migration_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Migration {migration_id} not found.")

    if sync:
        return orchestrator.execute_migration(
            migration_id,
            use_ai_assistance=use_ai_assistance,
            ai_disclosure_accepted=ai_disclosure_accepted,
        )

    worker.submit(
        migration_id,
        use_ai_assistance=use_ai_assistance,
        ai_disclosure_accepted=ai_disclosure_accepted,
    )
    return orchestrator.store.get(migration_id) or rec


@router.get("/migrations", response_model=dict)
def list_migrations(
    request: Request,
    limit: int = Query(default=100, ge=1, le=500),
    offset: int = Query(default=0, ge=0),
) -> dict:
    orchestrator, _, _ = _deps(request)
    items: list[MigrationSummaryItem] = orchestrator.store.list_all(limit=limit, offset=offset)
    return {
        "items": [i.model_dump(mode="json") for i in items],
        "stats": {
            "total": len(items),
            "completed": sum(1 for i in items if i.status == MigrationLifecycle.COMPLETED),
            "partial": sum(1 for i in items if i.status == MigrationLifecycle.PARTIAL),
            "failed": sum(1 for i in items if i.status == MigrationLifecycle.FAILED),
            "manual_review": sum(1 for i in items if i.status == MigrationLifecycle.MANUAL_REVIEW),
            "in_progress": sum(
                1
                for i in items
                if i.status
                in (
                    MigrationLifecycle.PENDING,
                    MigrationLifecycle.QUEUED,
                    MigrationLifecycle.ANALYZING,
                    MigrationLifecycle.TRANSFORMING,
                    MigrationLifecycle.VALIDATING,
                    MigrationLifecycle.PACKAGING,
                )
            ),
            "supported_languages": ["python", "java", "c", "cpp"],
        },
    }


@router.get("/migrations/{migration_id}", response_model=MigrationRecord)
def get_migration(request: Request, migration_id: str) -> MigrationRecord:
    orchestrator, _, _ = _deps(request)
    rec = orchestrator.store.get(migration_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Migration {migration_id} not found.")
    return rec


@router.get("/migrations/{migration_id}/findings")
def get_migration_findings(request: Request, migration_id: str) -> dict:
    orchestrator, _, _ = _deps(request)
    rec = orchestrator.store.get(migration_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Migration {migration_id} not found.")
    return {
        "migration_id": migration_id,
        "languages_detected": [l.model_dump(mode="json") for l in rec.languages_detected],
        "findings": [f.model_dump(mode="json") for f in rec.findings],
    }


@router.get("/migrations/{migration_id}/diff")
def get_migration_diff(request: Request, migration_id: str) -> dict:
    orchestrator, _, _ = _deps(request)
    rec = orchestrator.store.get(migration_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Migration {migration_id} not found.")
    return {
        "migration_id": migration_id,
        "files": [d.model_dump(mode="json") for d in rec.diffs],
        "unified_patch": combine_unified_patches(rec.diffs),
    }


@router.get("/migrations/{migration_id}/report")
def get_migration_report(
    request: Request,
    migration_id: str,
    format: str = Query(default="json", pattern="^(json|markdown)$"),
):
    orchestrator, _, _ = _deps(request)
    try:
        report: MigrationReport = orchestrator.get_report(migration_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    if format == "markdown":
        md_path = orchestrator.artifacts.get_artifact_path(migration_id, "migration_report.md")
        if md_path is not None:
            return PlainTextResponse(md_path.read_text(encoding="utf-8"), media_type="text/markdown")
        from qshield_migration.reporting import render_markdown_report

        return PlainTextResponse(render_markdown_report(report), media_type="text/markdown")
    return report


@router.get("/migrations/{migration_id}/download")
def download_migration_artifact(
    request: Request,
    migration_id: str,
    artifact: str = Query(default="zip", pattern="^(zip|patch|report|report_md|validation)$"),
):
    orchestrator, _, _ = _deps(request)
    rec = orchestrator.store.get(migration_id)
    if rec is None:
        raise HTTPException(status_code=404, detail=f"Migration {migration_id} not found.")

    mapping = {
        "zip": ("migrated_repo.zip", "application/zip", f"{Path(rec.project_name).stem}-migrated.zip"),
        "patch": ("unified_patch.diff", "text/plain", f"{migration_id}.diff"),
        "report": ("migration_report.json", "application/json", f"{migration_id}-report.json"),
        "report_md": ("migration_report.md", "text/markdown", f"{migration_id}-report.md"),
        "validation": ("validation_report.json", "application/json", f"{migration_id}-validation.json"),
    }
    filename, media_type, download_name = mapping[artifact]
    path = orchestrator.artifacts.get_artifact_path(migration_id, filename)
    if path is None or not path.exists():
        raise HTTPException(status_code=404, detail=f"Artifact '{artifact}' is not ready yet for {migration_id}.")
    return FileResponse(path=path, media_type=media_type, filename=download_name)


@router.post("/migrations/{migration_id}/cancel", response_model=MigrationRecord)
def cancel_migration(request: Request, migration_id: str) -> MigrationRecord:
    orchestrator, _, _ = _deps(request)
    try:
        return orchestrator.request_cancel(migration_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except InvalidLifecycleTransitionError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc


@router.post("/migrations/{migration_id}/rollback", response_model=RollbackResponse)
def rollback_migration(request: Request, migration_id: str) -> RollbackResponse:
    orchestrator, _, _ = _deps(request)
    try:
        return orchestrator.rollback_migration(migration_id)
    except KeyError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    except FileNotFoundError as exc:
        raise HTTPException(status_code=409, detail=str(exc)) from exc
