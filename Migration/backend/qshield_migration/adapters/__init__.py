"""Language transformation adapters behind a unified registry."""

from __future__ import annotations

from qshield_migration.schemas import Language

from .base import BaseLanguageAdapter, ByteSpanEdit, FileTransformationResult
from .c_cpp_adapter import CAdapter, CppAdapter
from .java_adapter import JavaAdapter
from .manifest_updater import ManifestUpdater
from .python_adapter import PythonAdapter


def get_adapter(language: Language) -> BaseLanguageAdapter | None:
    adapters: dict[Language, BaseLanguageAdapter] = {
        Language.PYTHON: PythonAdapter(),
        Language.JAVA: JavaAdapter(),
        Language.C: CAdapter(),
        Language.CPP: CppAdapter(),
    }
    return adapters.get(language)


__all__ = [
    "BaseLanguageAdapter",
    "ByteSpanEdit",
    "CAdapter",
    "CppAdapter",
    "FileTransformationResult",
    "JavaAdapter",
    "ManifestUpdater",
    "PythonAdapter",
    "get_adapter",
]
