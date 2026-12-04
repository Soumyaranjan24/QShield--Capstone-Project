"""AST-based cryptographic context analysis across Python, Java, C, and C++."""

from __future__ import annotations

from pathlib import Path

from qshield_migration.detection import ManifestInfo
from qshield_migration.schemas import CryptoFinding, Language

from .base import CryptoAnalyzer
from .c_cpp_analyzer import CCryptoAnalyzer, CppCryptoAnalyzer
from .java_analyzer import JavaCryptoAnalyzer
from .python_analyzer import PythonCryptoAnalyzer


class MultiLanguageCryptoAnalyzer:
    """Dispatches AST cryptographic context analysis to the appropriate language analyzer."""

    def __init__(self) -> None:
        self._analyzers: dict[Language, CryptoAnalyzer] = {
            Language.PYTHON: PythonCryptoAnalyzer(),
            Language.JAVA: JavaCryptoAnalyzer(),
            Language.C: CCryptoAnalyzer(),
            Language.CPP: CppCryptoAnalyzer(),
        }

    def analyze_repository(
        self,
        repo_root: Path,
        file_languages: dict[str, Language],
        manifests: list[ManifestInfo],
    ) -> list[CryptoFinding]:
        all_findings: list[CryptoFinding] = []
        for rel_path, lang in sorted(file_languages.items()):
            analyzer = self._analyzers.get(lang)
            if analyzer is None:
                continue
            fpath = repo_root / rel_path
            if not fpath.is_file():
                continue
            all_findings.extend(analyzer.analyze_file(fpath, rel_path, manifests=manifests))
        return all_findings


__all__ = [
    "CCryptoAnalyzer",
    "CppCryptoAnalyzer",
    "CryptoAnalyzer",
    "JavaCryptoAnalyzer",
    "MultiLanguageCryptoAnalyzer",
    "PythonCryptoAnalyzer",
]
