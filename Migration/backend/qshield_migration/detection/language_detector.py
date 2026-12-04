"""Multi-signal automatic programming language and crypto library detector."""

from __future__ import annotations

import ast
import re
from pathlib import Path

from qshield_migration.schemas import Language, LanguageDetectionEvidence

from .manifest_parser import ManifestInfo, discover_manifests

try:
    import tree_sitter_c
    import tree_sitter_cpp
    import tree_sitter_java
    from tree_sitter import Language as TSLanguage
    from tree_sitter import Parser as TSParser

    _TS_C_LANG = TSLanguage(tree_sitter_c.language())
    _TS_CPP_LANG = TSLanguage(tree_sitter_cpp.language())
    _TS_JAVA_LANG = TSLanguage(tree_sitter_java.language())
    _HAS_TREE_SITTER = True
except Exception:
    _HAS_TREE_SITTER = False
    _TS_C_LANG = None
    _TS_CPP_LANG = None
    _TS_JAVA_LANG = None


SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "target", "build", "dist", ".idea", ".vscode"}

PYTHON_EXTS = {".py"}
JAVA_EXTS = {".java"}
C_SOURCE_EXTS = {".c"}
CPP_SOURCE_EXTS = {".cpp", ".cc", ".cxx"}
CPP_HEADER_EXTS = {".hpp", ".hh", ".hxx"}
AMBIGUOUS_HEADER_EXTS = {".h"}

_CPP_HEADER_MARKERS = re.compile(
    r"\b(?:namespace|class|template|constexpr|noexcept|public:|private:|protected:|std::|nullptr|using\s+namespace)\b"
    r"|#\s*include\s*<(?:string|vector|memory|iostream|stdexcept|array|cstdint|cstring)>"
)

_PY_CRYPTO_IMPORT_RE = re.compile(
    r"^\s*(?:import|from)\s+(hashlib|cryptography|Crypto|Cryptodome|secrets|random|argon2|bcrypt|passlib|hmac|ssl)\b",
    re.MULTILINE,
)
_JAVA_CRYPTO_IMPORT_RE = re.compile(
    r"^\s*import\s+(javax\.crypto\.|java\.security\.|java\.util\.Random|org\.bouncycastle\.|org\.springframework\.security\.crypto\.)",
    re.MULTILINE,
)
_C_CPP_CRYPTO_INCLUDE_RE = re.compile(
    r'#\s*include\s*[<"](openssl/[^">]+|sodium\.h|gcrypt\.h|mbedtls/[^">]+|wolfssl/[^">]+|random|stdlib\.h)[">]'
)


def _ts_parse_ok(lang_obj: object | None, source_bytes: bytes) -> bool:
    if not _HAS_TREE_SITTER or lang_obj is None:
        return False
    parser = TSParser(lang_obj)
    tree = parser.parse(source_bytes)
    return tree.root_node is not None and not tree.root_node.has_error


class LanguageDetector:
    """Detects Python, Java, C, and C++ in single or mixed-language repositories without user input."""

    def detect(self, repo_root: Path) -> tuple[list[LanguageDetectionEvidence], list[ManifestInfo], dict[str, Language]]:
        manifests = discover_manifests(repo_root)
        all_files: list[Path] = []
        for p in sorted(repo_root.rglob("*")):
            if not p.is_file():
                continue
            if any(part in SKIP_DIRS for part in p.parts):
                continue
            all_files.append(p)

        # First classify unambiguous files so .h headers can use sibling context
        rel_map: dict[str, Language] = {}
        c_stems: set[tuple[Path, str]] = set()
        cpp_stems: set[tuple[Path, str]] = set()
        has_any_c = False
        has_any_cpp = False

        for p in all_files:
            ext = p.suffix.lower()
            rel = p.relative_to(repo_root).as_posix()
            if ext in PYTHON_EXTS:
                rel_map[rel] = Language.PYTHON
            elif ext in JAVA_EXTS:
                rel_map[rel] = Language.JAVA
            elif ext in C_SOURCE_EXTS:
                rel_map[rel] = Language.C
                c_stems.add((p.parent, p.stem))
                has_any_c = True
            elif ext in CPP_SOURCE_EXTS or ext in CPP_HEADER_EXTS:
                rel_map[rel] = Language.CPP
                cpp_stems.add((p.parent, p.stem))
                has_any_cpp = True

        # Disambiguate .h headers between C and C++
        for p in all_files:
            if p.suffix.lower() not in AMBIGUOUS_HEADER_EXTS:
                continue
            rel = p.relative_to(repo_root).as_posix()
            text = p.read_text(encoding="utf-8", errors="ignore")
            key = (p.parent, p.stem)
            if _CPP_HEADER_MARKERS.search(text) and 'extern "C"' not in text:
                rel_map[rel] = Language.CPP
            elif key in cpp_stems and key not in c_stems:
                rel_map[rel] = Language.CPP
            elif key in c_stems:
                rel_map[rel] = Language.C
            elif has_any_cpp and not has_any_c:
                rel_map[rel] = Language.CPP
            else:
                rel_map[rel] = Language.C

        # Aggregate evidence per language
        buckets: dict[Language, dict] = {
            lang: {
                "files": [],
                "signals": set(),
                "manifests": [],
                "libraries": {},
                "ast_verified": 0,
            }
            for lang in (Language.PYTHON, Language.JAVA, Language.C, Language.CPP)
        }

        for manifest in manifests:
            target_langs = [manifest.language_hint]
            if manifest.manager == "cmake":
                target_langs = []
                if manifest.raw_metadata.get("has_c") == "true" or has_any_c:
                    target_langs.append(Language.C)
                if manifest.raw_metadata.get("has_cxx") == "true" or has_any_cpp:
                    target_langs.append(Language.CPP)
                if not target_langs:
                    target_langs = [manifest.language_hint]
            for lang in target_langs:
                if lang in buckets:
                    buckets[lang]["manifests"].append(manifest.path)
                    buckets[lang]["signals"].add(f"manifest:{manifest.manager}")
                    for dep_name, dep_ver in manifest.dependencies.items():
                        buckets[lang]["libraries"][dep_name] = dep_ver

        for rel, lang in rel_map.items():
            full_path = repo_root / rel
            text = full_path.read_text(encoding="utf-8", errors="ignore")
            raw_bytes = text.encode("utf-8", errors="ignore")
            b = buckets[lang]
            b["files"].append(rel)
            b["signals"].add(f"extension:{full_path.suffix.lower()}")

            if lang == Language.PYTHON:
                try:
                    ast.parse(text)
                    b["ast_verified"] += 1
                    b["signals"].add("ast:python_stdlib")
                except SyntaxError:
                    pass
                for m in _PY_CRYPTO_IMPORT_RE.finditer(text):
                    b["libraries"].setdefault(m.group(1), None)
                    b["signals"].add(f"import:{m.group(1)}")

            elif lang == Language.JAVA:
                if _ts_parse_ok(_TS_JAVA_LANG, raw_bytes):
                    b["ast_verified"] += 1
                    b["signals"].add("ast:tree_sitter_java")
                for m in _JAVA_CRYPTO_IMPORT_RE.finditer(text):
                    lib = m.group(1).rstrip(".")
                    b["libraries"].setdefault(lib, None)
                    b["signals"].add(f"import:{lib}")

            elif lang == Language.C:
                if _ts_parse_ok(_TS_C_LANG, raw_bytes):
                    b["ast_verified"] += 1
                    b["signals"].add("ast:tree_sitter_c")
                for m in _C_CPP_CRYPTO_INCLUDE_RE.finditer(text):
                    inc = m.group(1)
                    lib = "openssl" if inc.startswith("openssl/") else inc
                    b["libraries"].setdefault(lib, None)
                    b["signals"].add(f"include:{inc}")

            elif lang == Language.CPP:
                if _ts_parse_ok(_TS_CPP_LANG, raw_bytes):
                    b["ast_verified"] += 1
                    b["signals"].add("ast:tree_sitter_cpp")
                for m in _C_CPP_CRYPTO_INCLUDE_RE.finditer(text):
                    inc = m.group(1)
                    lib = "openssl" if inc.startswith("openssl/") else inc
                    b["libraries"].setdefault(lib, None)
                    b["signals"].add(f"include:{inc}")

        results: list[LanguageDetectionEvidence] = []
        for lang, b in buckets.items():
            if not b["files"] and not b["manifests"]:
                continue
            file_count = len(b["files"])
            ast_ratio = (b["ast_verified"] / file_count) if file_count else 0.0
            conf = 0.55 if file_count > 0 else 0.25
            if ast_ratio > 0:
                conf += 0.25 * ast_ratio
            if b["manifests"]:
                conf += 0.1
            if b["libraries"]:
                conf += 0.1
            results.append(
                LanguageDetectionEvidence(
                    language=lang,
                    file_count=file_count,
                    files=b["files"],
                    confidence=round(min(conf, 1.0), 3),
                    signals=sorted(b["signals"]),
                    manifests=sorted(set(b["manifests"])),
                    detected_libraries=b["libraries"],
                )
            )
        return results, manifests, rel_map
