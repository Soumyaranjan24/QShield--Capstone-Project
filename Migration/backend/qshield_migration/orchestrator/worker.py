"""Asynchronous background worker managing concurrent migration executions."""

from __future__ import annotations

from concurrent.futures import Future, ThreadPoolExecutor
import threading

from .engine import MigrationOrchestrator


class BackgroundMigrationWorker:
    """Thread-pool worker executing migrations asynchronously with idempotent job tracking."""

    def __init__(self, orchestrator: MigrationOrchestrator, max_workers: int = 4) -> None:
        self.orchestrator = orchestrator
        self._executor = ThreadPoolExecutor(max_workers=max_workers, thread_name_prefix="qshield-mig")
        self._active: dict[str, Future] = {}
        self._lock = threading.Lock()

    def submit(
        self,
        migration_id: str,
        *,
        use_ai_assistance: bool = False,
        ai_disclosure_accepted: bool = False,
    ) -> bool:
        with self._lock:
            existing = self._active.get(migration_id)
            if existing is not None and not existing.done():
                return False
            fut = self._executor.submit(
                self.orchestrator.execute_migration,
                migration_id,
                use_ai_assistance=use_ai_assistance,
                ai_disclosure_accepted=ai_disclosure_accepted,
            )
            self._active[migration_id] = fut
            return True

    def shutdown(self) -> None:
        self._executor.shutdown(wait=False)
