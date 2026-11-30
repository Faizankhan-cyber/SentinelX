"""FastAPI application factory, middleware, lifespan startup, and health check."""

from contextlib import asynccontextmanager
from fastapi import Depends, FastAPI
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.orm import Session
from .config import settings
from .database import SessionLocal, get_db, init_db
from .routers import assets, audit, auth, events, identity, incidents, overview
from .schemas import HealthResponse
from .seed import seed_database


@asynccontextmanager
async def lifespan(_app: FastAPI):
    """Initialize SQLite schema and seed demo security telemetry on startup."""
    init_db()
    if settings.auto_seed:
        db = SessionLocal()
        try:
            seed_database(db)
        finally:
            db.close()
    yield


def create_app() -> FastAPI:
    """Create and configure the SentinelX FastAPI application."""
    application = FastAPI(
        title=settings.app_name,
        version=settings.app_version,
        description="AI-powered cloud security operations platform backend.",
        lifespan=lifespan,
    )

    application.add_middleware(
        CORSMiddleware,
        allow_origins=settings.cors_origin_list,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "PUT", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type"],
    )

    @application.get("/health", response_model=HealthResponse, tags=["Health"])
    def health(db: Session = Depends(get_db)) -> HealthResponse:
        """Unauthenticated service and database connectivity check."""
        db.execute(text("SELECT 1"))
        return HealthResponse(
            status="ok",
            service="sentinelx-api",
            version=settings.app_version,
            database="connected",
        )

    api_prefix = "/api/v1"
    application.include_router(auth.router, prefix=api_prefix)
    application.include_router(overview.router, prefix=api_prefix)
    application.include_router(events.router, prefix=api_prefix)
    application.include_router(incidents.router, prefix=api_prefix)
    application.include_router(identity.router, prefix=api_prefix)
    application.include_router(audit.router, prefix=api_prefix)
    application.include_router(assets.router, prefix=api_prefix)

    return application


app = create_app()
