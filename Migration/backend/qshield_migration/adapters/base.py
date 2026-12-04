"""Base interfaces and AST edit primitives for language transformation adapters."""

from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from pathlib import Path

from qshield_migration.schemas import CryptoFinding, Language, RecipeSpec


@dataclass(frozen=True)
class ByteSpanEdit:
    """Non-overlapping AST-anchored source text replacement."""

    start_byte: int
    end_byte: int
    replacement: str
    finding_id: str
    recipe_id: str


@dataclass
class FileTransformationResult:
    file_path: str
    language: Language
    changed: bool
    original_content: str
    migrated_content: str
    applied_recipes: list[str] = field(default_factory=list)
    transformed_finding_ids: list[str] = field(default_factory=list)
    failed_findings: list[tuple[str, str]] = field(default_factory=list)
    notes: list[str] = field(default_factory=list)


def apply_byte_edits(source_bytes: bytes, edits: list[ByteSpanEdit]) -> tuple[str, list[ByteSpanEdit], list[tuple[str, str]]]:
    """Apply non-overlapping byte-span edits deterministically; detect and reject conflicts."""
    if not edits:
        return source_bytes.decode("utf-8", errors="ignore"), [], []

    # Sort descending by start_byte so earlier offsets stay valid; detect overlaps first.
    sorted_asc = sorted(edits, key=lambda e: (e.start_byte, e.end_byte))
    accepted: list[ByteSpanEdit] = []
    conflicts: list[tuple[str, str]] = []

    last_end = -1
    for edit in sorted_asc:
        if edit.start_byte < last_end:
            conflicts.append(
                (
                    edit.finding_id,
                    f"Conflicting overlapping AST transformation at byte range {edit.start_byte}:{edit.end_byte}.",
                )
            )
            continue
        accepted.append(edit)
        last_end = edit.end_byte

    buf = bytearray(source_bytes)
    for edit in sorted(accepted, key=lambda e: e.start_byte, reverse=True):
        buf[edit.start_byte : edit.end_byte] = edit.replacement.encode("utf-8")

    return buf.decode("utf-8", errors="ignore"), accepted, conflicts


class BaseLanguageAdapter(ABC):
    """Common interface for all automated language transformation adapters."""

    language: Language

    @abstractmethod
    def transform_file(
        self,
        file_path: Path,
        rel_path: str,
        findings_with_recipes: list[tuple[CryptoFinding, RecipeSpec]],
    ) -> FileTransformationResult:
        ...
