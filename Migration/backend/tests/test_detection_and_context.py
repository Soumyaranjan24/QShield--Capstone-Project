"""Tests for automatic language detection, C/C++ header disambiguation, and AST context analysis."""

from __future__ import annotations

from pathlib import Path

from qshield_migration.analysis import MultiLanguageCryptoAnalyzer
from qshield_migration.detection import LanguageDetector
from qshield_migration.recipes import RecipeRegistry
from qshield_migration.schemas import CryptoOperation, Language


def test_mixed_language_detection_and_header_disambiguation(tmp_path: Path):
    (tmp_path / "app.py").write_text("import hashlib\n", encoding="utf-8")
    (tmp_path / "Service.java").write_text("public class Service {}\n", encoding="utf-8")
    (tmp_path / "legacy.c").write_text("#include <openssl/evp.h>\nint f(void) { return 0; }\n", encoding="utf-8")
    (tmp_path / "legacy.h").write_text("#ifndef LEGACY_H\n#define LEGACY_H\nint f(void);\n#endif\n", encoding="utf-8")
    (tmp_path / "modern.hpp").write_text("#pragma once\nclass Modern {};\n", encoding="utf-8")
    (tmp_path / "helper.h").write_text("#pragma once\n#include <string>\nnamespace ns { class Box {}; }\n", encoding="utf-8")
    (tmp_path / "modern.cpp").write_text('#include "helper.h"\nint g() { return 1; }\n', encoding="utf-8")

    detector = LanguageDetector()
    evidence, _manifests, file_langs = detector.detect(tmp_path)
    detected_set = {e.language for e in evidence}
    assert detected_set == {Language.PYTHON, Language.JAVA, Language.C, Language.CPP}
    assert file_langs["legacy.h"] == Language.C
    assert file_langs["helper.h"] == Language.CPP


def test_purpose_aware_context_analysis_python(tmp_path: Path):
    py_file = tmp_path / "mixed_context.py"
    py_file.write_text(
        '''
import hashlib as hl
import random as rng

SECRET_KEY = "hardcoded-test-secret"

def hash_password(password: str) -> str:
    return hl.md5(password.encode()).hexdigest()

def compute_cache_etag(blob: bytes) -> str:
    return hl.md5(blob).hexdigest()

def hash_document_integrity(doc: bytes) -> str:
    return hl.sha1(doc).hexdigest()

def generate_session_token() -> int:
    return rng.randint(1000, 9999)

def simulate_dice_roll() -> int:
    return rng.randint(1, 6)

def opaque_helper(x: bytes) -> str:
    return hl.md5(x).hexdigest()
''',
        encoding="utf-8",
    )

    detector = LanguageDetector()
    _ev, manifests, file_langs = detector.detect(tmp_path)
    analyzer = MultiLanguageCryptoAnalyzer()
    findings = analyzer.analyze_repository(tmp_path, file_langs, manifests)
    registry = RecipeRegistry()

    by_fn = {(f.function_context, f.algorithm): f for f in findings}

    pw = by_fn[("hash_password", "MD5")]
    assert pw.operation == CryptoOperation.PASSWORD_HASHING
    assert registry.match_finding(pw)[0].recipe_id == "PY-PASSWORD-MD5-001"

    etag = by_fn[("compute_cache_etag", "MD5")]
    assert etag.operation == CryptoOperation.NON_SECURITY_CHECKSUM
    assert etag.is_insecure is False

    integ = by_fn[("hash_document_integrity", "SHA-1")]
    assert integ.operation == CryptoOperation.GENERAL_HASHING
    assert registry.match_finding(integ)[0].recipe_id == "PY-HASH-SHA256-001"

    tok = by_fn[("generate_session_token", "PRNG (random)")]
    assert tok.operation == CryptoOperation.RANDOM_GENERATION
    assert registry.match_finding(tok)[0].recipe_id == "PY-RANDOM-SECRETS-001"

    dice = by_fn[("simulate_dice_roll", "PRNG (random)")]
    assert dice.operation == CryptoOperation.NON_SECURITY_RANDOM
    assert dice.is_insecure is False

    opaque = by_fn[("opaque_helper", "MD5")]
    assert opaque.operation == CryptoOperation.UNKNOWN
    recipe, reason = registry.match_finding(opaque)
    assert recipe is None and "Manual review" in (reason or "") or "unambiguously" in (reason or "")

    hardcoded = [f for f in findings if f.algorithm == "HARDCODED_KEY"]
    assert len(hardcoded) == 1
    recipe_hk, reason_hk = registry.match_finding(hardcoded[0])
    assert recipe_hk is None and "Hardcoded cryptographic key" in (reason_hk or "")
