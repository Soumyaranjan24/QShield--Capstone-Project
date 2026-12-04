"""Abstract storage interfaces for future QShield PostgreSQL / object storage integration."""

from __future__ import annotations

from abc import ABC, abstractmethod
from pathlib import Path

from qshield_migration.schemas import (
    MigrationAttemptRecord,
    MigrationLifecycle,
    MigrationRecord,
    MigrationSummaryItem,
)


class MigrationStore(ABC):
    """Durable persistence interface for migration records and attempt history."""

    @abstractmethod
    def create(self, record: MigrationRecord) -> MigrationRecord:
        ...

    @abstractmethod
    def get(self, migration_id: str) -> MigrationRecord | None:
        ...

    @abstractmethod
    def update(self, record: MigrationRecord) -> MigrationRecord:
        ...

    @abstractmethod
    def list_all(self, limit: int = 100, offset: int = 0) -> list[MigrationSummaryItem]:
        ...

    @abstractmethod
    def transition_status(
        self,
        migration_id: str,
        new_status: MigrationLifecycle,
        stage: str | None = None,
        detail: str | None = None,
        error_message: str | None = None,
    ) -> MigrationRecord:
        ...

    @abstractmethod
    def append_attempt(self, attempt: MigrationAttemptRecord) -> None:
        ...

    @abstractmethod
    def update_attempt(self, attempt: MigrationAttemptRecord) -> None:
        ...


class ArtifactStorage(ABC):
    """Isolated repository and artifact storage interface."""

    @abstractmethod
    def save_upload(self, migration_id: str, filename: str, content: bytes) -> tuple[Path, str]:
        ...

    @abstractmethod
    def extract_to_workspace(self, migration_id: str, archive_path: Path) -> Path:
        ...

    @abstractmethod
    def get_working_dir(self, migration_id: str) -> Path:
        ...

    @abstractmethod
    def get_baseline_dir(self, migration_id: str) -> Path:
        ...

    @abstractmethod
    def restore_baseline(self, migration_id: str) -> list[str]:
        ...

    @abstractmethod
    def package_migrated_repo(self, migration_id: str) -> Path:
        ...

    @abstractmethod
    def save_artifact_text(self, migration_id: str, name: str, content: str) -> Path:
        ...

    @abstractmethod
    def get_artifact_path(self, migration_id: str, name: str) -> Path | None:
        ...

    @abstractmethod
    def cleanup_workspace(self, migration_id: str) -> None:
        ...
