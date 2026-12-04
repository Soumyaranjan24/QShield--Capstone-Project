"""Unified diff generation for modified source and manifest files."""

from __future__ import annotations

import difflib

from qshield_migration.schemas import FileDiffRecord


def build_file_diff(
    file_path: str,
    language: str,
    original_content: str,
    migrated_content: str,
    applied_recipes: list[str],
    finding_ids: list[str],
) -> FileDiffRecord:
    orig_lines = original_content.splitlines(keepends=True)
    mig_lines = migrated_content.splitlines(keepends=True)
    diff_lines = list(
        difflib.unified_diff(
            orig_lines,
            mig_lines,
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
            lineterm="\n",
        )
    )
    added = sum(1 for ln in diff_lines if ln.startswith("+") and not ln.startswith("+++"))
    removed = sum(1 for ln in diff_lines if ln.startswith("-") and not ln.startswith("---"))
    return FileDiffRecord(
        file_path=file_path,
        language=language,
        original_content=original_content,
        migrated_content=migrated_content,
        unified_diff="".join(diff_lines),
        applied_recipes=applied_recipes,
        finding_ids=finding_ids,
        lines_added=added,
        lines_removed=removed,
    )


def combine_unified_patches(diffs: list[FileDiffRecord]) -> str:
    return "\n".join(d.unified_diff for d in diffs if d.unified_diff)
