"""Runtime configuration for QShield Standalone Migration Engine."""

from __future__ import annotations

from pathlib import Path

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_prefix="QSHIELD_", env_file=".env", extra="ignore")

    app_name: str = "QShield Automated Cryptographic Migration Engine"
    app_version: str = "1.0.0"
    data_dir: Path = Path(__file__).resolve().parent.parent / "data"
    db_path: Path | None = None
    ollama_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.2"
    max_workers: int = 4
    cors_origins: list[str] = ["http://localhost:5173", "http://127.0.0.1:5173"]

    @property
    def resolved_db_path(self) -> Path:
        return self.db_path or (self.data_dir / "qshield_migrations.db")
