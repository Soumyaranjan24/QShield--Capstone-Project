"""Secure ZIP extraction, isolated workspace management, rollback snapshots, and packaging."""

from __future__ import annotations

import hashlib
import os
import shutil
import stat
import zipfile
from pathlib import Path, PurePosixPath

from .interfaces import ArtifactStorage


class UnsafeArchiveError(ValueError):
    """Raised when an uploaded archive violates security or structural constraints."""


class LocalArtifactStorage(ArtifactStorage):
    """Manages isolated workspaces, original repository preservation, and output artifacts."""

    MAX_ARCHIVE_BYTES = 50 * 1024 * 1024        # 50 MB compressed
    MAX_UNCOMPRESSED_BYTES = 150 * 1024 * 1024  # 150 MB total uncompressed
    MAX_SINGLE_FILE_BYTES = 20 * 1024 * 1024    # 20 MB per file
    MAX_FILE_COUNT = 5000

    def __init__(self, base_dir: Path) -> None:
        self.base_dir = Path(base_dir).resolve()
        self.uploads_dir = self.base_dir / "uploads"
        self.workspaces_dir = self.base_dir / "workspaces"
        self.artifacts_dir = self.base_dir / "artifacts"
        for d in (self.uploads_dir, self.workspaces_dir, self.artifacts_dir):
            d.mkdir(parents=True, exist_ok=True)

    def save_upload(self, migration_id: str, filename: str, content: bytes) -> tuple[Path, str]:
        if len(content) == 0:
            raise UnsafeArchiveError("Uploaded archive is empty.")
        if len(content) > self.MAX_ARCHIVE_BYTES:
            raise UnsafeArchiveError(
                f"Archive exceeds maximum allowed size of {self.MAX_ARCHIVE_BYTES // (1024 * 1024)} MB."
            )
        safe_name = Path(filename or "repository.zip").name
        if not safe_name.lower().endswith(".zip"):
            raise UnsafeArchiveError("Only .zip repository archives are supported.")

        upload_dir = self.uploads_dir / migration_id
        upload_dir.mkdir(parents=True, exist_ok=True)
        archive_path = upload_dir / "original.zip"
        archive_path.write_bytes(content)
        sha256 = hashlib.sha256(content).hexdigest()
        return archive_path, sha256

    def _validate_member(self, info: zipfile.ZipInfo, root: Path, running_total: int) -> tuple[Path, int]:
        raw_name = info.filename.replace("\\", "/")
        if not raw_name or raw_name.startswith("/") or ":" in raw_name.split("/")[0]:
            raise UnsafeArchiveError(f"Unsafe absolute or drive path in archive: {info.filename}")

        posix = PurePosixPath(raw_name)
        if any(part == ".." for part in posix.parts):
            raise UnsafeArchiveError(f"Path traversal detected in archive entry: {info.filename}")

        # Unix symlink check via external_attr upper 16 bits
        unix_mode = (info.external_attr >> 16) & 0o170000
        if unix_mode == stat.S_IFLNK:
            raise UnsafeArchiveError(f"Symlink entries are prohibited in uploaded archives: {info.filename}")

        if info.file_size > self.MAX_SINGLE_FILE_BYTES:
            raise UnsafeArchiveError(f"Archive entry exceeds single-file limit: {info.filename}")

        new_total = running_total + info.file_size
        if new_total > self.MAX_UNCOMPRESSED_BYTES:
            raise UnsafeArchiveError("Archive uncompressed size exceeds security limit (potential ZIP bomb).")

        dest = (root / posix).resolve()
        if not dest.is_relative_to(root.resolve()):
            raise UnsafeArchiveError(f"Resolved archive path escapes workspace: {info.filename}")
        return dest, new_total

    def extract_to_workspace(self, migration_id: str, archive_path: Path) -> Path:
        ws_root = self.workspaces_dir / migration_id
        working = ws_root / "working"
        baseline = ws_root / "baseline"

        for target in (working, baseline):
            if target.exists():
                shutil.rmtree(target)
            target.mkdir(parents=True, exist_ok=True)

        try:
            with zipfile.ZipFile(archive_path, "r") as zf:
                infos = zf.infolist()
                if len(infos) > self.MAX_FILE_COUNT:
                    raise UnsafeArchiveError(
                        f"Archive contains {len(infos)} entries, exceeding limit of {self.MAX_FILE_COUNT}."
                    )
                total_bytes = 0
                for info in infos:
                    dest, total_bytes = self._validate_member(info, working, total_bytes)
                    if info.is_dir():
                        dest.mkdir(parents=True, exist_ok=True)
                        continue
                    dest.parent.mkdir(parents=True, exist_ok=True)
                    with zf.open(info, "r") as src, open(dest, "wb") as dst:
                        shutil.copyfileobj(src, dst, length=64 * 1024)
        except zipfile.BadZipFile as exc:
            raise UnsafeArchiveError(f"Invalid or corrupted ZIP archive: {exc}") from exc

        # If the ZIP wraps everything in a single top-level directory, keep structure intact
        # while ensuring baseline snapshot mirrors working exactly.
        shutil.copytree(working, baseline, dirs_exist_ok=True)
        return working

    def get_working_dir(self, migration_id: str) -> Path:
        return self.workspaces_dir / migration_id / "working"

    def get_baseline_dir(self, migration_id: str) -> Path:
        return self.workspaces_dir / migration_id / "baseline"

    def restore_baseline(self, migration_id: str) -> list[str]:
        working = self.get_working_dir(migration_id)
        baseline = self.get_baseline_dir(migration_id)
        if not baseline.exists():
            raise FileNotFoundError(f"No rollback baseline snapshot exists for migration {migration_id}.")

        restored: list[str] = []
        for path in baseline.rglob("*"):
            if path.is_file():
                rel = path.relative_to(baseline)
                restored.append(rel.as_posix())

        if working.exists():
            shutil.rmtree(working)
        shutil.copytree(baseline, working)
        return sorted(restored)

    def package_migrated_repo(self, migration_id: str) -> Path:
        working = self.get_working_dir(migration_id)
        if not working.exists():
            raise FileNotFoundError(f"Working directory missing for migration {migration_id}.")
        art_dir = self.artifacts_dir / migration_id
        art_dir.mkdir(parents=True, exist_ok=True)
        out_zip = art_dir / "migrated_repo.zip"

        with zipfile.ZipFile(out_zip, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            for root, _, files in os.walk(working):
                root_path = Path(root)
                for fname in sorted(files):
                    fpath = root_path / fname
                    if fpath.is_symlink():
                        continue
                    rel = fpath.relative_to(working).as_posix()
                    zf.write(fpath, arcname=rel)
        return out_zip

    def save_artifact_text(self, migration_id: str, name: str, content: str) -> Path:
        art_dir = self.artifacts_dir / migration_id
        art_dir.mkdir(parents=True, exist_ok=True)
        safe_name = Path(name).name
        target = art_dir / safe_name
        target.write_text(content, encoding="utf-8")
        return target

    def get_artifact_path(self, migration_id: str, name: str) -> Path | None:
        safe_name = Path(name).name
        target = self.artifacts_dir / migration_id / safe_name
        return target if target.exists() else None

    def cleanup_workspace(self, migration_id: str) -> None:
        ws_root = self.workspaces_dir / migration_id
        if ws_root.exists():
            shutil.rmtree(ws_root, ignore_errors=True)
