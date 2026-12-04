"""SQLite-backed durable migration persistence store."""

from __future__ import annotations

import json
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path

from qshield_migration.schemas import (
    ALLOWED_LIFECYCLE_TRANSITIONS,
    CryptoFinding,
    DependencyUpdateRecord,
    FileDiffRecord,
    LanguageDetectionEvidence,
    MigrationAttemptRecord,
    MigrationLifecycle,
    MigrationRecord,
    MigrationSummaryItem,
    ValidationSummary,
)

from .interfaces import MigrationStore


class InvalidLifecycleTransitionError(ValueError):
    """Raised when attempting an illegal migration lifecycle state transition."""


class SQLiteMigrationStore(MigrationStore):
    """Thread-safe SQLite migration persistence with strict lifecycle state enforcement."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        self._init_schema()

    def _init_schema(self) -> None:
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS migrations (
                    migration_id TEXT PRIMARY KEY,
                    assessment_id TEXT,
                    project_name TEXT NOT NULL,
                    archive_filename TEXT NOT NULL,
                    archive_sha256 TEXT NOT NULL,
                    status TEXT NOT NULL,
                    current_stage TEXT NOT NULL,
                    progress_detail TEXT NOT NULL,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    languages_json TEXT NOT NULL,
                    findings_json TEXT NOT NULL,
                    diffs_json TEXT NOT NULL,
                    dependency_updates_json TEXT NOT NULL,
                    validation_json TEXT NOT NULL,
                    error_message TEXT,
                    migrated_zip_ready INTEGER NOT NULL DEFAULT 0,
                    report_ready INTEGER NOT NULL DEFAULT 0,
                    rollback_available INTEGER NOT NULL DEFAULT 0,
                    logs_json TEXT NOT NULL
                )
                """
            )
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS migration_attempts (
                    attempt_id TEXT PRIMARY KEY,
                    migration_id TEXT NOT NULL,
                    attempt_number INTEGER NOT NULL,
                    status TEXT NOT NULL,
                    started_at TEXT NOT NULL,
                    completed_at TEXT,
                    transformed_files_count INTEGER NOT NULL DEFAULT 0,
                    findings_total INTEGER NOT NULL DEFAULT 0,
                    findings_migrated INTEGER NOT NULL DEFAULT 0,
                    findings_manual_review INTEGER NOT NULL DEFAULT 0,
                    findings_failed INTEGER NOT NULL DEFAULT 0,
                    validation_status TEXT NOT NULL,
                    error_message TEXT,
                    rollback_available INTEGER NOT NULL DEFAULT 0,
                    FOREIGN KEY (migration_id) REFERENCES migrations(migration_id) ON DELETE CASCADE
                )
                """
            )
            self._conn.commit()

    def _row_to_record(self, row: sqlite3.Row) -> MigrationRecord:
        attempts_rows = self._conn.execute(
            "SELECT * FROM migration_attempts WHERE migration_id = ? ORDER BY attempt_number ASC",
            (row["migration_id"],),
        ).fetchall()
        attempts = [
            MigrationAttemptRecord(
                attempt_id=a["attempt_id"],
                migration_id=a["migration_id"],
                attempt_number=a["attempt_number"],
                status=MigrationLifecycle(a["status"]),
                started_at=datetime.fromisoformat(a["started_at"]),
                completed_at=datetime.fromisoformat(a["completed_at"]) if a["completed_at"] else None,
                transformed_files_count=a["transformed_files_count"],
                findings_total=a["findings_total"],
                findings_migrated=a["findings_migrated"],
                findings_manual_review=a["findings_manual_review"],
                findings_failed=a["findings_failed"],
                validation_status=a["validation_status"],
                error_message=a["error_message"],
                rollback_available=bool(a["rollback_available"]),
            )
            for a in attempts_rows
        ]
        return MigrationRecord(
            migration_id=row["migration_id"],
            assessment_id=row["assessment_id"],
            project_name=row["project_name"],
            archive_filename=row["archive_filename"],
            archive_sha256=row["archive_sha256"],
            status=MigrationLifecycle(row["status"]),
            current_stage=row["current_stage"],
            progress_detail=row["progress_detail"],
            created_at=datetime.fromisoformat(row["created_at"]),
            updated_at=datetime.fromisoformat(row["updated_at"]),
            started_at=datetime.fromisoformat(row["started_at"]) if row["started_at"] else None,
            completed_at=datetime.fromisoformat(row["completed_at"]) if row["completed_at"] else None,
            languages_detected=[
                LanguageDetectionEvidence.model_validate(item)
                for item in json.loads(row["languages_json"])
            ],
            findings=[CryptoFinding.model_validate(item) for item in json.loads(row["findings_json"])],
            diffs=[FileDiffRecord.model_validate(item) for item in json.loads(row["diffs_json"])],
            dependency_updates=[
                DependencyUpdateRecord.model_validate(item)
                for item in json.loads(row["dependency_updates_json"])
            ],
            validation=ValidationSummary.model_validate(json.loads(row["validation_json"])),
            attempts=attempts,
            error_message=row["error_message"],
            migrated_zip_ready=bool(row["migrated_zip_ready"]),
            report_ready=bool(row["report_ready"]),
            rollback_available=bool(row["rollback_available"]),
            logs=json.loads(row["logs_json"]),
        )

    def create(self, record: MigrationRecord) -> MigrationRecord:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO migrations (
                    migration_id, assessment_id, project_name, archive_filename, archive_sha256,
                    status, current_stage, progress_detail, created_at, updated_at,
                    started_at, completed_at, languages_json, findings_json, diffs_json,
                    dependency_updates_json, validation_json, error_message,
                    migrated_zip_ready, report_ready, rollback_available, logs_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    record.migration_id,
                    record.assessment_id,
                    record.project_name,
                    record.archive_filename,
                    record.archive_sha256,
                    record.status.value,
                    record.current_stage,
                    record.progress_detail,
                    record.created_at.isoformat(),
                    record.updated_at.isoformat(),
                    record.started_at.isoformat() if record.started_at else None,
                    record.completed_at.isoformat() if record.completed_at else None,
                    json.dumps([x.model_dump(mode="json") for x in record.languages_detected]),
                    json.dumps([x.model_dump(mode="json") for x in record.findings]),
                    json.dumps([x.model_dump(mode="json") for x in record.diffs]),
                    json.dumps([x.model_dump(mode="json") for x in record.dependency_updates]),
                    json.dumps(record.validation.model_dump(mode="json")),
                    record.error_message,
                    int(record.migrated_zip_ready),
                    int(record.report_ready),
                    int(record.rollback_available),
                    json.dumps(record.logs),
                ),
            )
            self._conn.commit()
            return self.get(record.migration_id)  # type: ignore[return-value]

    def get(self, migration_id: str) -> MigrationRecord | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM migrations WHERE migration_id = ?", (migration_id,)
            ).fetchone()
            return self._row_to_record(row) if row else None

    def update(self, record: MigrationRecord) -> MigrationRecord:
        with self._lock:
            record.updated_at = datetime.now(timezone.utc)
            self._conn.execute(
                """
                UPDATE migrations SET
                    assessment_id = ?,
                    project_name = ?,
                    status = ?,
                    current_stage = ?,
                    progress_detail = ?,
                    updated_at = ?,
                    started_at = ?,
                    completed_at = ?,
                    languages_json = ?,
                    findings_json = ?,
                    diffs_json = ?,
                    dependency_updates_json = ?,
                    validation_json = ?,
                    error_message = ?,
                    migrated_zip_ready = ?,
                    report_ready = ?,
                    rollback_available = ?,
                    logs_json = ?
                WHERE migration_id = ?
                """,
                (
                    record.assessment_id,
                    record.project_name,
                    record.status.value,
                    record.current_stage,
                    record.progress_detail,
                    record.updated_at.isoformat(),
                    record.started_at.isoformat() if record.started_at else None,
                    record.completed_at.isoformat() if record.completed_at else None,
                    json.dumps([x.model_dump(mode="json") for x in record.languages_detected]),
                    json.dumps([x.model_dump(mode="json") for x in record.findings]),
                    json.dumps([x.model_dump(mode="json") for x in record.diffs]),
                    json.dumps([x.model_dump(mode="json") for x in record.dependency_updates]),
                    json.dumps(record.validation.model_dump(mode="json")),
                    record.error_message,
                    int(record.migrated_zip_ready),
                    int(record.report_ready),
                    int(record.rollback_available),
                    json.dumps(record.logs),
                    record.migration_id,
                ),
            )
            self._conn.commit()
            return self.get(record.migration_id)  # type: ignore[return-value]

    def transition_status(
        self,
        migration_id: str,
        new_status: MigrationLifecycle,
        stage: str | None = None,
        detail: str | None = None,
        error_message: str | None = None,
    ) -> MigrationRecord:
        with self._lock:
            current = self.get(migration_id)
            if current is None:
                raise KeyError(f"Migration {migration_id} not found.")
            if new_status != current.status:
                allowed = ALLOWED_LIFECYCLE_TRANSITIONS.get(current.status, set())
                if new_status not in allowed:
                    raise InvalidLifecycleTransitionError(
                        f"Illegal transition from {current.status.value} to {new_status.value}"
                    )
            current.status = new_status
            if stage is not None:
                current.current_stage = stage
            if detail is not None:
                current.progress_detail = detail
            if error_message is not None:
                current.error_message = error_message
            now = datetime.now(timezone.utc)
            if new_status in (MigrationLifecycle.ANALYZING,) and current.started_at is None:
                current.started_at = now
            if new_status in (
                MigrationLifecycle.COMPLETED,
                MigrationLifecycle.PARTIAL,
                MigrationLifecycle.FAILED,
                MigrationLifecycle.CANCELLED,
                MigrationLifecycle.MANUAL_REVIEW,
            ):
                current.completed_at = now
            return self.update(current)

    def list_all(self, limit: int = 100, offset: int = 0) -> list[MigrationSummaryItem]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT * FROM migrations ORDER BY created_at DESC LIMIT ? OFFSET ?",
                (limit, offset),
            ).fetchall()
            items: list[MigrationSummaryItem] = []
            for row in rows:
                langs = [
                    LanguageDetectionEvidence.model_validate(x).language
                    for x in json.loads(row["languages_json"])
                ]
                findings = [CryptoFinding.model_validate(x) for x in json.loads(row["findings_json"])]
                val = ValidationSummary.model_validate(json.loads(row["validation_json"]))
                items.append(
                    MigrationSummaryItem(
                        migration_id=row["migration_id"],
                        assessment_id=row["assessment_id"],
                        project_name=row["project_name"],
                        archive_filename=row["archive_filename"],
                        status=MigrationLifecycle(row["status"]),
                        current_stage=row["current_stage"],
                        created_at=datetime.fromisoformat(row["created_at"]),
                        completed_at=(
                            datetime.fromisoformat(row["completed_at"])
                            if row["completed_at"]
                            else None
                        ),
                        languages=langs,
                        findings_count=len(findings),
                        migrated_count=sum(1 for f in findings if f.disposition.value == "TRANSFORMED"),
                        manual_review_count=sum(
                            1 for f in findings if f.disposition.value == "MANUAL_REVIEW"
                        ),
                        validation_status=val.overall_status,
                    )
                )
            return items

    def append_attempt(self, attempt: MigrationAttemptRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO migration_attempts (
                    attempt_id, migration_id, attempt_number, status, started_at, completed_at,
                    transformed_files_count, findings_total, findings_migrated,
                    findings_manual_review, findings_failed, validation_status,
                    error_message, rollback_available
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    attempt.attempt_id,
                    attempt.migration_id,
                    attempt.attempt_number,
                    attempt.status.value,
                    attempt.started_at.isoformat(),
                    attempt.completed_at.isoformat() if attempt.completed_at else None,
                    attempt.transformed_files_count,
                    attempt.findings_total,
                    attempt.findings_migrated,
                    attempt.findings_manual_review,
                    attempt.findings_failed,
                    attempt.validation_status.value,
                    attempt.error_message,
                    int(attempt.rollback_available),
                ),
            )
            self._conn.commit()

    def update_attempt(self, attempt: MigrationAttemptRecord) -> None:
        with self._lock:
            self._conn.execute(
                """
                UPDATE migration_attempts SET
                    status = ?,
                    completed_at = ?,
                    transformed_files_count = ?,
                    findings_total = ?,
                    findings_migrated = ?,
                    findings_manual_review = ?,
                    findings_failed = ?,
                    validation_status = ?,
                    error_message = ?,
                    rollback_available = ?
                WHERE attempt_id = ?
                """,
                (
                    attempt.status.value,
                    attempt.completed_at.isoformat() if attempt.completed_at else None,
                    attempt.transformed_files_count,
                    attempt.findings_total,
                    attempt.findings_migrated,
                    attempt.findings_manual_review,
                    attempt.findings_failed,
                    attempt.validation_status.value,
                    attempt.error_message,
                    int(attempt.rollback_available),
                    attempt.attempt_id,
                ),
            )
            self._conn.commit()
