"""Tests for archive security, rollback, lifecycle transitions, and external FindingInput contract."""

from __future__ import annotations

import io
import stat
import zipfile
from pathlib import Path

import pytest

from qshield_migration.orchestrator import MigrationOrchestrator
from qshield_migration.schemas import (
    CryptoOperation,
    FindingDisposition,
    FindingInput,
    Language,
    MigrationLifecycle,
)
from qshield_migration.storage import (
    InvalidLifecycleTransitionError,
    LocalArtifactStorage,
    SQLiteMigrationStore,
    UnsafeArchiveError,
)
from tests.conftest import make_zip_bytes


def test_malicious_zip_path_traversal_and_symlink_rejected(tmp_path: Path):
    store = SQLiteMigrationStore(tmp_path / "test.db")
    artifacts = LocalArtifactStorage(tmp_path / "data")
    orch = MigrationOrchestrator(store=store, artifacts=artifacts)

    # 1. Path traversal
    bad_zip = make_zip_bytes({"../../escape.py": "print(1)\n"})
    with pytest.raises(UnsafeArchiveError, match="Path traversal"):
        orch.create_assessment("evil.zip", bad_zip)

    # 2. Symlink entry
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        info = zipfile.ZipInfo("link.py")
        info.external_attr = (stat.S_IFLNK | 0o777) << 16
        zf.writestr(info, "/etc/passwd")
    with pytest.raises(UnsafeArchiveError, match="Symlink"):
        orch.create_assessment("symlink.zip", buf.getvalue())

    # 3. Corrupted ZIP
    with pytest.raises(UnsafeArchiveError, match="Invalid or corrupted"):
        orch.create_assessment("corrupt.zip", b"not-a-zip")


def test_rollback_restores_exact_original_files(tmp_path: Path):
    store = SQLiteMigrationStore(tmp_path / "test.db")
    artifacts = LocalArtifactStorage(tmp_path / "data")
    orch = MigrationOrchestrator(store=store, artifacts=artifacts)

    orig_py = "import hashlib\ndef hash_document_integrity(b):\n    return hashlib.md5(b).hexdigest()\n"
    zbytes = make_zip_bytes({"app.py": orig_py})
    rec = orch.create_assessment("app.zip", zbytes)
    done = orch.execute_migration(rec.migration_id)
    assert done.status == MigrationLifecycle.COMPLETED
    assert len(done.diffs) == 1

    working_file = artifacts.get_working_dir(rec.migration_id) / "app.py"
    assert "sha256" in working_file.read_text(encoding="utf-8")

    rb = orch.rollback_migration(rec.migration_id)
    assert rb.rolled_back is True
    assert working_file.read_text(encoding="utf-8") == orig_py
    after = store.get(rec.migration_id)
    assert after is not None and after.status == MigrationLifecycle.PENDING and after.diffs == []


def test_lifecycle_transition_guard(tmp_path: Path):
    store = SQLiteMigrationStore(tmp_path / "test.db")
    artifacts = LocalArtifactStorage(tmp_path / "data")
    orch = MigrationOrchestrator(store=store, artifacts=artifacts)
    rec = orch.create_assessment("app.zip", make_zip_bytes({"a.py": "x = 1\n"}))
    with pytest.raises(InvalidLifecycleTransitionError):
        store.transition_status(rec.migration_id, MigrationLifecycle.COMPLETED)


def test_external_qshield_scanner_finding_input_contract(tmp_path: Path):
    store = SQLiteMigrationStore(tmp_path / "test.db")
    artifacts = LocalArtifactStorage(tmp_path / "data")
    orch = MigrationOrchestrator(store=store, artifacts=artifacts)

    zbytes = make_zip_bytes(
        {
            "hasher.py": "import hashlib\ndef digest_blob(b):\n    return hashlib.md5(b).hexdigest()\n",
        }
    )
    ext = [
        FindingInput(
            finding_id="QSH-EXT-001",
            assessment_id="ASM-42",
            file_path="hasher.py",
            language=Language.PYTHON,
            algorithm="MD5",
            library="hashlib",
            api="hashlib.md5",
            line_number=3,
            operation=CryptoOperation.GENERAL_HASHING,
            evidence="External QShield scanner reported MD5 integrity digest.",
            confidence=0.95,
        )
    ]
    rec = orch.create_assessment("ext.zip", zbytes, assessment_id="ASM-42", external_findings=ext)
    done = orch.execute_migration(rec.migration_id)
    assert done.assessment_id == "ASM-42"
    assert done.findings[0].disposition == FindingDisposition.TRANSFORMED
    assert done.status == MigrationLifecycle.COMPLETED
