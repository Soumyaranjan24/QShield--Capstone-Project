"""Central Migration Orchestrator coordinating Detect -> Understand -> Match -> Transform -> Validate -> Package -> Report."""

from __future__ import annotations

import json
import threading
import uuid
from datetime import datetime, timezone
from pathlib import Path

from qshield_migration.adapters import ManifestUpdater, get_adapter
from qshield_migration.ai import LocalOllamaAssistant
from qshield_migration.analysis import MultiLanguageCryptoAnalyzer
from qshield_migration.detection import LanguageDetector, discover_manifests
from qshield_migration.recipes import RecipeRegistry
from qshield_migration.reporting import (
    build_file_diff,
    build_migration_report,
    combine_unified_patches,
    render_markdown_report,
)
from qshield_migration.schemas import (
    CryptoFinding,
    FileDiffRecord,
    FindingDisposition,
    FindingInput,
    Language,
    MigrationAttemptRecord,
    MigrationLifecycle,
    MigrationRecord,
    MigrationReport,
    RollbackResponse,
    ValidationStatus,
    ValidationSummary,
)
from qshield_migration.storage import ArtifactStorage, MigrationStore
from qshield_migration.validation import ValidationEngine


class MigrationCancelledError(RuntimeError):
    """Raised when a running migration is cancelled safely between stages."""


class MigrationOrchestrator:
    """Coordinates end-to-end automated cryptographic migrations."""

    def __init__(
        self,
        store: MigrationStore,
        artifacts: ArtifactStorage,
        registry: RecipeRegistry | None = None,
        ai_assistant: LocalOllamaAssistant | None = None,
    ) -> None:
        self.store = store
        self.artifacts = artifacts
        self.registry = registry or RecipeRegistry()
        self.ai_assistant = ai_assistant or LocalOllamaAssistant()
        self.language_detector = LanguageDetector()
        self.analyzer = MultiLanguageCryptoAnalyzer()
        self.manifest_updater = ManifestUpdater()
        self.validator = ValidationEngine()
        self._cancel_flags: dict[str, threading.Event] = {}
        self._lock = threading.RLock()

    def _log(self, record: MigrationRecord, message: str) -> None:
        ts = datetime.now(timezone.utc).strftime("%H:%M:%S")
        record.logs.append(f"[{ts}] {message}")

    def _check_cancel(self, migration_id: str) -> None:
        ev = self._cancel_flags.get(migration_id)
        if ev is not None and ev.is_set():
            raise MigrationCancelledError("Migration cancelled by user request.")

    def create_assessment(
        self,
        filename: str,
        archive_bytes: bytes,
        *,
        project_name: str | None = None,
        assessment_id: str | None = None,
        external_findings: list[FindingInput] | None = None,
    ) -> MigrationRecord:
        """Accept uploaded ZIP, extract to isolated workspace, detect languages, analyze & match recipes."""
        migration_id = "MIG-" + uuid.uuid4().hex[:10].upper()
        now = datetime.now(timezone.utc)

        archive_path, sha256 = self.artifacts.save_upload(migration_id, filename, archive_bytes)
        working_dir = self.artifacts.extract_to_workspace(migration_id, archive_path)

        languages_detected, manifests, file_languages = self.language_detector.detect(working_dir)

        if external_findings:
            findings = [CryptoFinding(**f.model_dump()) for f in external_findings]
        else:
            findings = self.analyzer.analyze_repository(working_dir, file_languages, manifests)

        self._classify_findings(findings)

        derived_name = project_name or Path(filename).stem
        record = MigrationRecord(
            migration_id=migration_id,
            assessment_id=assessment_id,
            project_name=derived_name,
            archive_filename=Path(filename).name,
            archive_sha256=sha256,
            status=MigrationLifecycle.PENDING,
            current_stage="ASSESSED",
            progress_detail=(
                f"Detected {len(languages_detected)} language(s) and {len(findings)} cryptographic finding(s)."
            ),
            created_at=now,
            updated_at=now,
            languages_detected=languages_detected,
            findings=findings,
            rollback_available=True,
            logs=[
                f"[{now.strftime('%H:%M:%S')}] Archive validated (SHA-256: {sha256[:12]}...) and extracted to isolated workspace.",
                f"[{now.strftime('%H:%M:%S')}] Detected languages: {[l.language.value for l in languages_detected]}",
                f"[{now.strftime('%H:%M:%S')}] Analyzed {len(findings)} finding(s): "
                f"{sum(1 for f in findings if f.disposition == FindingDisposition.ELIGIBLE)} eligible, "
                f"{sum(1 for f in findings if f.disposition == FindingDisposition.MANUAL_REVIEW)} manual review.",
            ],
        )
        return self.store.create(record)

    def _classify_findings(self, findings: list[CryptoFinding]) -> None:
        for f in findings:
            if not f.is_insecure:
                f.disposition = FindingDisposition.NOT_APPLICABLE
                f.manual_review_reason = "Identified as non-security usage; preserved unchanged."
                continue
            recipe, reason = self.registry.match_finding(f)
            if recipe is not None:
                f.disposition = FindingDisposition.ELIGIBLE
                f.matched_recipe_id = recipe.recipe_id
                f.matched_recipe_version = recipe.version
                f.replacement_algorithm = recipe.replacement_algorithm
                f.replacement_api = recipe.replacement_api
                f.manual_review_reason = None
            else:
                f.disposition = FindingDisposition.MANUAL_REVIEW
                f.manual_review_reason = reason

    def request_cancel(self, migration_id: str) -> MigrationRecord:
        with self._lock:
            ev = self._cancel_flags.setdefault(migration_id, threading.Event())
            ev.set()
            rec = self.store.get(migration_id)
            if rec is None:
                raise KeyError(f"Migration {migration_id} not found.")
            if rec.status in (MigrationLifecycle.PENDING, MigrationLifecycle.QUEUED):
                return self.store.transition_status(
                    migration_id,
                    MigrationLifecycle.CANCELLED,
                    stage="CANCELLED",
                    detail="Cancelled before execution started.",
                )
            return rec

    def execute_migration(
        self,
        migration_id: str,
        *,
        use_ai_assistance: bool = False,
        ai_disclosure_accepted: bool = False,
    ) -> MigrationRecord:
        record = self.store.get(migration_id)
        if record is None:
            raise KeyError(f"Migration {migration_id} not found.")

        # Idempotency guard: avoid duplicate concurrent executions
        if record.status in (
            MigrationLifecycle.ANALYZING,
            MigrationLifecycle.TRANSFORMING,
            MigrationLifecycle.VALIDATING,
            MigrationLifecycle.PACKAGING,
        ):
            return record

        cancel_ev = self._cancel_flags.setdefault(migration_id, threading.Event())
        cancel_ev.clear()

        attempt_num = len(record.attempts) + 1
        attempt = MigrationAttemptRecord(
            attempt_id="ATT-" + uuid.uuid4().hex[:8].upper(),
            migration_id=migration_id,
            attempt_number=attempt_num,
            status=MigrationLifecycle.QUEUED,
            started_at=datetime.now(timezone.utc),
            findings_total=len(record.findings),
            rollback_available=True,
        )
        self.store.append_attempt(attempt)

        try:
            # Ensure clean baseline before running (safe retries)
            if record.status != MigrationLifecycle.PENDING:
                self.artifacts.restore_baseline(migration_id)

            record = self.store.transition_status(
                migration_id,
                MigrationLifecycle.QUEUED,
                stage="QUEUED",
                detail=f"Attempt #{attempt_num} queued.",
            )

            # ANALYZING
            self._check_cancel(migration_id)
            record = self.store.transition_status(
                migration_id,
                MigrationLifecycle.ANALYZING,
                stage="ANALYZING",
                detail="Resolving language ASTs, contexts, and recipe bindings.",
            )
            working_dir = self.artifacts.get_working_dir(migration_id)
            languages_detected, manifests, file_languages = self.language_detector.detect(working_dir)
            record.languages_detected = languages_detected

            # Re-classify findings cleanly on retry
            self._classify_findings(record.findings)

            # Optional AI notes ONLY for MANUAL_REVIEW findings when explicitly consented
            if use_ai_assistance and ai_disclosure_accepted:
                for f in record.findings:
                    if f.disposition == FindingDisposition.MANUAL_REVIEW:
                        note = self.ai_assistant.explain_manual_review(
                            f, enabled=True, disclosure_accepted=True
                        )
                        if note:
                            f.ai_assistance_note = note
                            f.ai_generated = True

            eligible = [f for f in record.findings if f.disposition == FindingDisposition.ELIGIBLE]
            if not eligible:
                self._log(record, "No eligible automated recipes matched; routing to MANUAL_REVIEW.")
                record.validation = ValidationSummary(overall_status=ValidationStatus.MANUAL_REVIEW)
                self.store.update(record)
                record = self.store.transition_status(
                    migration_id,
                    MigrationLifecycle.MANUAL_REVIEW,
                    stage="MANUAL_REVIEW",
                    detail="All insecure findings require manual review.",
                )
                self._finalize_artifacts_and_attempt(record, attempt)
                return self.store.get(migration_id)  # type: ignore[return-value]

            self.store.update(record)

            # TRANSFORMING
            self._check_cancel(migration_id)
            record = self.store.transition_status(
                migration_id,
                MigrationLifecycle.TRANSFORMING,
                stage="TRANSFORMING",
                detail=f"Applying AST transformations to {len(eligible)} finding(s).",
            )

            # Group eligible findings from the freshly loaded record so mutations persist
            by_file: dict[str, list[CryptoFinding]] = {}
            for f in record.findings:
                if f.disposition == FindingDisposition.ELIGIBLE:
                    by_file.setdefault(f.file_path, []).append(f)

            diffs: list[FileDiffRecord] = []
            applied_recipe_specs = []
            modified_files: list[str] = []

            for rel_path, file_findings in sorted(by_file.items()):
                self._check_cancel(migration_id)
                lang = file_findings[0].language
                adapter = get_adapter(lang)
                fpath = working_dir / rel_path
                if adapter is None or not fpath.is_file():
                    for f in file_findings:
                        f.disposition = FindingDisposition.FAILED
                        f.manual_review_reason = f"No adapter or source file for {rel_path}."
                    continue

                pairs = []
                for f in file_findings:
                    spec = self.registry.get(f.matched_recipe_id or "")
                    if spec is not None:
                        pairs.append((f, spec))

                res = adapter.transform_file(fpath, rel_path, pairs)
                if res.changed:
                    fpath.write_text(res.migrated_content, encoding="utf-8")
                    modified_files.append(rel_path)
                    diffs.append(
                        build_file_diff(
                            rel_path,
                            lang.value,
                            res.original_content,
                            res.migrated_content,
                            res.applied_recipes,
                            res.transformed_finding_ids,
                        )
                    )
                    self._log(record, f"Transformed `{rel_path}` using {res.applied_recipes}.")

                for f in file_findings:
                    if f.finding_id in res.transformed_finding_ids:
                        f.disposition = FindingDisposition.TRANSFORMED
                        spec = self.registry.get(f.matched_recipe_id or "")
                        if spec:
                            applied_recipe_specs.append(spec)
                    else:
                        fail_msg = next(
                            (msg for fid, msg in res.failed_findings if fid == f.finding_id),
                            "Transformation did not apply cleanly.",
                        )
                        f.disposition = FindingDisposition.FAILED
                        f.manual_review_reason = fail_msg
                        self._log(record, f"Finding {f.finding_id} failed in `{rel_path}`: {fail_msg}")

            # Snapshot manifests before updating so manifest diffs are also captured!
            manifest_before: dict[str, str] = {}
            for m in discover_manifests(working_dir):
                mp = working_dir / m.path
                if mp.is_file():
                    manifest_before[m.path] = mp.read_text(encoding="utf-8", errors="ignore")

            dep_updates = self.manifest_updater.apply_updates(working_dir, applied_recipe_specs)
            for upd in dep_updates:
                mp = working_dir / upd.manifest_path
                if upd.applied and mp.is_file():
                    after_txt = mp.read_text(encoding="utf-8", errors="ignore")
                    before_txt = manifest_before.get(upd.manifest_path, "")
                    if before_txt != after_txt:
                        modified_files.append(upd.manifest_path)
                        diffs.append(
                            build_file_diff(
                                upd.manifest_path,
                                upd.manager,
                                before_txt,
                                after_txt,
                                [],
                                [],
                            )
                        )
                        self._log(record, f"Updated dependency manifest `{upd.manifest_path}`: {upd.details}")

            record.diffs = diffs
            record.dependency_updates = dep_updates
            self.store.update(record)

            # VALIDATING
            self._check_cancel(migration_id)
            record = self.store.transition_status(
                migration_id,
                MigrationLifecycle.VALIDATING,
                stage="VALIDATING",
                detail="Running isolated syntax, compile, dependency, functional, security, and post-scan checks.",
            )
            validation = self.validator.validate(
                working_dir,
                file_languages,
                [d.file_path for d in diffs if d.file_path in file_languages],
                record.findings,
                dep_updates,
            )
            record.validation = validation
            self._log(record, f"Validation completed with status `{validation.overall_status.value}`.")
            self.store.update(record)

            # PACKAGING & REPORTING
            self._check_cancel(migration_id)
            record = self.store.transition_status(
                migration_id,
                MigrationLifecycle.PACKAGING,
                stage="PACKAGING",
                detail="Packaging migrated repository ZIP, unified patch, and migration reports.",
            )

            transformed_count = sum(1 for f in record.findings if f.disposition == FindingDisposition.TRANSFORMED)
            failed_count = sum(1 for f in record.findings if f.disposition == FindingDisposition.FAILED)
            manual_count = sum(1 for f in record.findings if f.disposition == FindingDisposition.MANUAL_REVIEW)

            if transformed_count == 0 and failed_count > 0:
                final_status = MigrationLifecycle.FAILED
            elif (
                failed_count > 0
                or manual_count > 0
                or validation.overall_status in (ValidationStatus.PARTIAL, ValidationStatus.NOT_RUN, ValidationStatus.FAILED)
            ):
                final_status = MigrationLifecycle.PARTIAL
            else:
                final_status = MigrationLifecycle.COMPLETED

            record = self.store.transition_status(
                migration_id,
                final_status,
                stage=final_status.value,
                detail=f"Migrated {transformed_count} finding(s); {manual_count} manual review; validation {validation.overall_status.value}.",
            )
            self._finalize_artifacts_and_attempt(record, attempt)
            return self.store.get(migration_id)  # type: ignore[return-value]

        except MigrationCancelledError as exc:
            self.artifacts.restore_baseline(migration_id)
            record = self.store.transition_status(
                migration_id,
                MigrationLifecycle.CANCELLED,
                stage="CANCELLED",
                detail=str(exc),
                error_message=str(exc),
            )
            attempt.status = MigrationLifecycle.CANCELLED
            attempt.completed_at = datetime.now(timezone.utc)
            attempt.error_message = str(exc)
            self.store.update_attempt(attempt)
            return record
        except Exception as exc:
            record = self.store.transition_status(
                migration_id,
                MigrationLifecycle.FAILED,
                stage="FAILED",
                detail=f"Migration failed: {exc}",
                error_message=str(exc),
            )
            attempt.status = MigrationLifecycle.FAILED
            attempt.completed_at = datetime.now(timezone.utc)
            attempt.error_message = str(exc)
            self.store.update_attempt(attempt)
            return record

    def _finalize_artifacts_and_attempt(
        self,
        record: MigrationRecord,
        attempt: MigrationAttemptRecord,
    ) -> None:
        self.artifacts.package_migrated_repo(record.migration_id)
        patch_txt = combine_unified_patches(record.diffs)
        self.artifacts.save_artifact_text(record.migration_id, "unified_patch.diff", patch_txt)
        self.artifacts.save_artifact_text(
            record.migration_id,
            "validation_report.json",
            record.validation.model_dump_json(indent=2),
        )
        report = build_migration_report(record, self.registry)
        self.artifacts.save_artifact_text(
            record.migration_id,
            "migration_report.json",
            report.model_dump_json(indent=2),
        )
        self.artifacts.save_artifact_text(
            record.migration_id,
            "migration_report.md",
            render_markdown_report(report),
        )
        record.migrated_zip_ready = True
        record.report_ready = True
        record.rollback_available = True
        self.store.update(record)

        attempt.status = record.status
        attempt.completed_at = datetime.now(timezone.utc)
        attempt.transformed_files_count = len(record.diffs)
        attempt.findings_migrated = sum(
            1 for f in record.findings if f.disposition == FindingDisposition.TRANSFORMED
        )
        attempt.findings_manual_review = sum(
            1 for f in record.findings if f.disposition == FindingDisposition.MANUAL_REVIEW
        )
        attempt.findings_failed = sum(
            1 for f in record.findings if f.disposition == FindingDisposition.FAILED
        )
        attempt.validation_status = record.validation.overall_status
        attempt.rollback_available = True
        self.store.update_attempt(attempt)

    def get_report(self, migration_id: str) -> MigrationReport:
        record = self.store.get(migration_id)
        if record is None:
            raise KeyError(f"Migration {migration_id} not found.")
        art = self.artifacts.get_artifact_path(migration_id, "migration_report.json")
        if art is not None:
            return MigrationReport.model_validate_json(art.read_text(encoding="utf-8"))
        return build_migration_report(record, self.registry)

    def rollback_migration(self, migration_id: str) -> RollbackResponse:
        record = self.store.get(migration_id)
        if record is None:
            raise KeyError(f"Migration {migration_id} not found.")
        restored = self.artifacts.restore_baseline(migration_id)
        record.diffs = []
        record.dependency_updates = []
        record.validation = ValidationSummary(overall_status=ValidationStatus.NOT_RUN)
        self._classify_findings(record.findings)
        self._log(record, f"Rolled back working repository to baseline snapshot ({len(restored)} files restored).")
        record.status = MigrationLifecycle.PENDING
        record.current_stage = "ROLLED_BACK"
        record.progress_detail = "Restored original baseline files."
        record.migrated_zip_ready = False
        record.report_ready = False
        self.store.update(record)
        return RollbackResponse(
            migration_id=migration_id,
            rolled_back=True,
            restored_files=restored,
            message=f"Restored {len(restored)} baseline file(s) for migration {migration_id}.",
        )
