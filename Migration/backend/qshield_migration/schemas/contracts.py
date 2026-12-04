"""Common API and integration contracts for QShield Cryptographic Migration Engine."""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Any

from pydantic import BaseModel, Field

from .enums import (
    CryptoOperation,
    FindingDisposition,
    Language,
    MigrationLifecycle,
    PostMigrationStatus,
    ValidationStatus,
)


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


class FindingInput(BaseModel):
    """Scanner-agnostic finding input contract compatible with future QShield scanner integration."""

    finding_id: str
    file_path: str
    language: Language
    algorithm: str
    library: str = "unknown"
    library_version: str | None = None
    api: str = ""
    line_number: int = 1
    column_number: int = 0
    end_line: int | None = None
    operation: CryptoOperation = CryptoOperation.UNKNOWN
    evidence: str = ""
    confidence: float = Field(0.0, ge=0.0, le=1.0)
    assessment_id: str | None = None
    imports: list[str] = Field(default_factory=list)
    function_context: str | None = None
    class_context: str | None = None
    parameters: dict[str, Any] = Field(default_factory=dict)
    metadata: dict[str, Any] = Field(default_factory=dict)


class CryptoFinding(FindingInput):
    """Enriched finding tracked through analysis, matching, transformation, and validation."""

    disposition: FindingDisposition = FindingDisposition.ELIGIBLE
    matched_recipe_id: str | None = None
    matched_recipe_version: str | None = None
    replacement_algorithm: str | None = None
    replacement_api: str | None = None
    manual_review_reason: str | None = None
    ai_assistance_note: str | None = None
    ai_generated: bool = False
    is_insecure: bool = True
    category: str = ""


class LanguageDetectionEvidence(BaseModel):
    language: Language
    file_count: int
    files: list[str] = Field(default_factory=list)
    confidence: float = Field(0.0, ge=0.0, le=1.0)
    signals: list[str] = Field(default_factory=list)
    manifests: list[str] = Field(default_factory=list)
    detected_libraries: dict[str, str | None] = Field(default_factory=dict)


class DependencyUpdateRecord(BaseModel):
    manager: str
    manifest_path: str
    package_name: str
    action: str
    version_constraint: str = ""
    applied: bool = False
    details: str = ""


class FileDiffRecord(BaseModel):
    file_path: str
    language: str
    original_content: str
    migrated_content: str
    unified_diff: str
    applied_recipes: list[str] = Field(default_factory=list)
    finding_ids: list[str] = Field(default_factory=list)
    lines_added: int = 0
    lines_removed: int = 0


class ValidationCheckResult(BaseModel):
    stage: str = Field(..., description="structural, syntax, dependency, functional, security, post_scan")
    name: str
    language: Language | None = None
    file_path: str | None = None
    status: ValidationStatus
    details: str = ""
    command: str | None = None
    exit_code: int | None = None
    duration_ms: int | None = None


class PostMigrationFindingComparison(BaseModel):
    finding_id: str
    file_path: str
    language: Language
    original_algorithm: str
    original_operation: CryptoOperation
    status: PostMigrationStatus
    details: str = ""


class ValidationSummary(BaseModel):
    overall_status: ValidationStatus = ValidationStatus.NOT_RUN
    stages: dict[str, ValidationStatus] = Field(default_factory=dict)
    checks: list[ValidationCheckResult] = Field(default_factory=list)
    post_migration_comparison: list[PostMigrationFindingComparison] = Field(default_factory=list)
    resolved_count: int = 0
    remaining_count: int = 0
    new_findings_count: int = 0
    manual_review_count: int = 0
    not_verified_count: int = 0


class MigrationAttemptRecord(BaseModel):
    attempt_id: str
    migration_id: str
    attempt_number: int
    status: MigrationLifecycle
    started_at: datetime
    completed_at: datetime | None = None
    transformed_files_count: int = 0
    findings_total: int = 0
    findings_migrated: int = 0
    findings_manual_review: int = 0
    findings_failed: int = 0
    validation_status: ValidationStatus = ValidationStatus.NOT_RUN
    error_message: str | None = None
    rollback_available: bool = False


class MigrationRequest(BaseModel):
    assessment_id: str | None = None
    external_findings: list[FindingInput] = Field(default_factory=list)
    use_ai_assistance: bool = False
    ai_disclosure_accepted: bool = False
    auto_apply: bool = True


class MigrationReport(BaseModel):
    migration_id: str
    assessment_id: str | None = None
    project_name: str
    archive_filename: str
    archive_sha256: str
    generated_at: datetime
    migration_status: MigrationLifecycle
    languages_detected: list[LanguageDetectionEvidence] = Field(default_factory=list)
    findings_selected: list[CryptoFinding] = Field(default_factory=list)
    recipes_applied: list[dict[str, Any]] = Field(default_factory=list)
    files_modified: list[str] = Field(default_factory=list)
    dependencies_changed: list[DependencyUpdateRecord] = Field(default_factory=list)
    diffs: list[FileDiffRecord] = Field(default_factory=list)
    validation: ValidationSummary = Field(default_factory=ValidationSummary)
    resolved_findings: list[PostMigrationFindingComparison] = Field(default_factory=list)
    remaining_findings: list[PostMigrationFindingComparison] = Field(default_factory=list)
    failed_migrations: list[dict[str, Any]] = Field(default_factory=list)
    manual_review_requirements: list[dict[str, Any]] = Field(default_factory=list)
    known_limitations: list[str] = Field(default_factory=list)
    security_disclaimer: str = (
        "Automated transformations apply deterministic, recipe-verified patterns. "
        "Items marked MANUAL_REVIEW or NOT_RUN require human security verification before production deployment."
    )


class MigrationRecord(BaseModel):
    migration_id: str
    assessment_id: str | None = None
    project_name: str
    archive_filename: str
    archive_sha256: str
    status: MigrationLifecycle
    current_stage: str = "CREATED"
    progress_detail: str = ""
    created_at: datetime
    updated_at: datetime
    started_at: datetime | None = None
    completed_at: datetime | None = None
    languages_detected: list[LanguageDetectionEvidence] = Field(default_factory=list)
    findings: list[CryptoFinding] = Field(default_factory=list)
    diffs: list[FileDiffRecord] = Field(default_factory=list)
    dependency_updates: list[DependencyUpdateRecord] = Field(default_factory=list)
    validation: ValidationSummary = Field(default_factory=ValidationSummary)
    attempts: list[MigrationAttemptRecord] = Field(default_factory=list)
    error_message: str | None = None
    migrated_zip_ready: bool = False
    report_ready: bool = False
    rollback_available: bool = False
    logs: list[str] = Field(default_factory=list)


class RollbackResponse(BaseModel):
    migration_id: str
    rolled_back: bool
    restored_files: list[str] = Field(default_factory=list)
    message: str
    timestamp: datetime = Field(default_factory=utc_now)


class MigrationSummaryItem(BaseModel):
    migration_id: str
    assessment_id: str | None = None
    project_name: str
    archive_filename: str
    status: MigrationLifecycle
    current_stage: str
    created_at: datetime
    completed_at: datetime | None = None
    languages: list[Language] = Field(default_factory=list)
    findings_count: int = 0
    migrated_count: int = 0
    manual_review_count: int = 0
    validation_status: ValidationStatus = ValidationStatus.NOT_RUN
