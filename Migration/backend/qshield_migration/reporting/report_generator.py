"""Structured JSON and Markdown migration report generator."""

from __future__ import annotations

from datetime import datetime, timezone

from qshield_migration.recipes import RecipeRegistry
from qshield_migration.schemas import (
    FindingDisposition,
    MigrationRecord,
    MigrationReport,
    PostMigrationStatus,
)


def build_migration_report(
    record: MigrationRecord,
    registry: RecipeRegistry,
) -> MigrationReport:
    recipes_applied: list[dict] = []
    seen_recipes: set[str] = set()
    for f in record.findings:
        if f.matched_recipe_id and f.matched_recipe_id not in seen_recipes:
            seen_recipes.add(f.matched_recipe_id)
            spec = registry.get(f.matched_recipe_id)
            if spec:
                recipes_applied.append(
                    {
                        "recipe_id": spec.recipe_id,
                        "version": spec.version,
                        "title": spec.title,
                        "language": spec.language.value,
                        "original_api": spec.original_api,
                        "replacement_api": spec.replacement_api,
                        "replacement_algorithm": spec.replacement_algorithm,
                        "status": spec.status.value,
                    }
                )

    resolved = [
        c for c in record.validation.post_migration_comparison if c.status == PostMigrationStatus.RESOLVED
    ]
    remaining = [
        c
        for c in record.validation.post_migration_comparison
        if c.status in (PostMigrationStatus.REMAINING, PostMigrationStatus.NEW)
    ]
    failed = [
        {
            "finding_id": f.finding_id,
            "file_path": f.file_path,
            "language": f.language.value,
            "algorithm": f.algorithm,
            "reason": f.manual_review_reason or "Transformation failed.",
        }
        for f in record.findings
        if f.disposition == FindingDisposition.FAILED
    ]
    manual_review = [
        {
            "finding_id": f.finding_id,
            "file_path": f.file_path,
            "line_number": f.line_number,
            "language": f.language.value,
            "algorithm": f.algorithm,
            "operation": f.operation.value,
            "reason": f.manual_review_reason or "Requires manual review.",
            "ai_assistance_note": f.ai_assistance_note,
            "ai_generated": f.ai_generated,
        }
        for f in record.findings
        if f.disposition == FindingDisposition.MANUAL_REVIEW
    ]

    limitations: list[str] = [
        "Legacy encrypted ciphertexts produced by DES/3DES/ECB require explicit batch re-encryption or legacy fallback keys.",
        "Hardcoded cryptographic keys/secrets are flagged for manual secret provisioning and rotation; never auto-generated.",
    ]
    for check in record.validation.checks:
        if check.status.value == "NOT_RUN":
            limitations.append(f"[{check.stage}] {check.name}: {check.details}")

    return MigrationReport(
        migration_id=record.migration_id,
        assessment_id=record.assessment_id,
        project_name=record.project_name,
        archive_filename=record.archive_filename,
        archive_sha256=record.archive_sha256,
        generated_at=datetime.now(timezone.utc),
        migration_status=record.status,
        languages_detected=record.languages_detected,
        findings_selected=record.findings,
        recipes_applied=recipes_applied,
        files_modified=[d.file_path for d in record.diffs],
        dependencies_changed=record.dependency_updates,
        diffs=record.diffs,
        validation=record.validation,
        resolved_findings=resolved,
        remaining_findings=remaining,
        failed_migrations=failed,
        manual_review_requirements=manual_review,
        known_limitations=list(dict.fromkeys(limitations)),
    )


def render_markdown_report(report: MigrationReport) -> str:
    lines = [
        f"# QShield Cryptographic Migration Report — `{report.migration_id}`",
        "",
        f"- **Project:** {report.project_name}",
        f"- **Assessment ID:** {report.assessment_id or 'standalone'}",
        f"- **Archive:** `{report.archive_filename}` (SHA-256: `{report.archive_sha256}`)",
        f"- **Migration Status:** `{report.migration_status.value}`",
        f"- **Generated At:** {report.generated_at.isoformat()}",
        "",
        "## 1. Languages Detected",
    ]
    for lang in report.languages_detected:
        lines.append(
            f"- **{lang.language.value}**: {lang.file_count} file(s), confidence={lang.confidence}, "
            f"libraries={list(lang.detected_libraries.keys())}"
        )
    lines.extend(["", "## 2. Recipes Applied"])
    if not report.recipes_applied:
        lines.append("- None")
    for r in report.recipes_applied:
        lines.append(
            f"- `{r['recipe_id']}` (v{r['version']}): {r['original_api']} -> {r['replacement_api']} ({r['replacement_algorithm']})"
        )
    lines.extend(["", "## 3. Files Modified"])
    for fp in report.files_modified:
        lines.append(f"- `{fp}`")
    lines.extend(["", "## 4. Dependencies Changed"])
    if not report.dependencies_changed:
        lines.append("- None")
    for dep in report.dependencies_changed:
        lines.append(f"- `{dep.manifest_path}` ({dep.manager}): {dep.package_name} {dep.version_constraint} [{dep.action}]")
    lines.extend(
        [
            "",
            "## 5. Validation Summary",
            f"- **Overall Status:** `{report.validation.overall_status.value}`",
            f"- **Resolved:** {report.validation.resolved_count} | **Remaining:** {report.validation.remaining_count} | **Manual Review:** {report.validation.manual_review_count} | **New:** {report.validation.new_findings_count}",
            "",
        ]
    )
    for chk in report.validation.checks:
        lines.append(f"- [{chk.status.value}] **{chk.stage} / {chk.name}**: {chk.details}")

    lines.extend(["", "## 6. Manual Review Requirements"])
    if not report.manual_review_requirements:
        lines.append("- None")
    for mr in report.manual_review_requirements:
        lines.append(f"- `{mr['file_path']}:{mr['line_number']}` ({mr['algorithm']} / {mr['operation']}): {mr['reason']}")

    lines.extend(["", "## 7. Known Limitations & Disclaimer"])
    for lim in report.known_limitations:
        lines.append(f"- {lim}")
    lines.append("")
    lines.append(f"> {report.security_disclaimer}")
    return "\n".join(lines)
