"""Base interfaces for language-specific cryptographic context analyzers."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from qshield_migration.detection import ManifestInfo
from qshield_migration.schemas import CryptoFinding, Language


class CryptoAnalyzer(ABC):
    """AST-based cryptographic context analyzer interface."""

    language: Language

    @abstractmethod
    def analyze_file(
        self,
        file_path: Path,
        rel_path: str,
        manifests: list[ManifestInfo] | None = None,
    ) -> list[CryptoFinding]:
        ...
