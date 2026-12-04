"""FastAPI application entry point for QShield Automated Cryptographic Migration Engine."""

from __future__ import annotations

from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, Response
from fastapi.staticfiles import StaticFiles

from qshield_migration.ai import LocalOllamaAssistant
from qshield_migration.orchestrator import BackgroundMigrationWorker, MigrationOrchestrator
from qshield_migration.recipes import RecipeRegistry
from qshield_migration.storage import LocalArtifactStorage, SQLiteMigrationStore

from .config import Settings
from .routes import migrations_router


def create_app(settings: Settings | None = None) -> FastAPI:
    cfg = settings or Settings()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        store = SQLiteMigrationStore(cfg.resolved_db_path)
        artifacts = LocalArtifactStorage(cfg.data_dir)
        registry = RecipeRegistry()
        ai = LocalOllamaAssistant(base_url=cfg.ollama_url, model=cfg.ollama_model)
        orchestrator = MigrationOrchestrator(store=store, artifacts=artifacts, registry=registry, ai_assistant=ai)
        worker = BackgroundMigrationWorker(orchestrator, max_workers=cfg.max_workers)

        app.state.settings = cfg
        app.state.store = store
        app.state.artifacts = artifacts
        app.state.registry = registry
        app.state.orchestrator = orchestrator
        app.state.worker = worker
        yield
        worker.shutdown()

    app = FastAPI(
        title=cfg.app_name,
        version=cfg.app_version,
        description=(
            "Standalone, AST-driven cryptographic migration engine supporting automatic language "
            "detection, context-aware recipe matching, real source transformation, isolated validation, "
            "and repository packaging for Python, Java, C, and C++."
        ),
        lifespan=lifespan,
    )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=cfg.cors_origins,
        allow_credentials=True,
        allow_methods=["*"],
        allow_headers=["*"],
    )

    app.include_router(migrations_router)

    frontend_dist = Path(__file__).resolve().parents[2] / "frontend" / "dist"
    if (frontend_dist / "index.html").is_file():
        assets_dir = frontend_dist / "assets"
        if assets_dir.is_dir():
            app.mount("/assets", StaticFiles(directory=str(assets_dir)), name="frontend-assets")

        @app.get("/", include_in_schema=False)
        def serve_frontend_index():
            return FileResponse(frontend_dist / "index.html")

    @app.get("/favicon.ico", include_in_schema=False)
    def favicon_empty():
        return Response(status_code=204)

    return app


app = create_app()
