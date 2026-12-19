import logging
import time
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError

from app.config import get_settings
from app.database import engine
from app.routes import assets, audit, auth, changes, dashboard, findings, notifications, projects, reports, scans, scheduled_jobs

logger = logging.getLogger("surfacewatch.http")


def database_is_ready() -> bool:
    with engine.connect() as connection:
        connection.execute(text("SELECT 1"))
    return True


def create_app() -> FastAPI:
    settings = get_settings()
    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        logger.info("API process starting", extra={"event": "startup"})
        try:
            yield
        finally:
            engine.dispose()
            logger.info("API process stopped", extra={"event": "shutdown"})

    app = FastAPI(
        title=settings.app_name,
        version="0.1.0",
        description="Safe attack surface monitoring for authorized assets only.",
        debug=settings.debug,
        lifespan=lifespan,
    )

    @app.middleware("http")
    async def add_security_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
        if settings.environment == "production":
            response.headers["Strict-Transport-Security"] = "max-age=31536000"
        return response

    @app.middleware("http")
    async def log_requests(request: Request, call_next):
        started_at = time.perf_counter()
        status_code = 500
        try:
            response = await call_next(request)
            status_code = response.status_code
            return response
        except Exception:
            logger.exception("Unhandled request failure path=%s", request.url.path, extra={"path": request.url.path})
            raise
        finally:
            duration_ms = round((time.perf_counter() - started_at) * 1000, 2)
            logger.info(
                "HTTP request completed method=%s path=%s status=%s duration_ms=%.2f",
                request.method,
                request.url.path,
                status_code,
                duration_ms,
                extra={
                    "method": request.method,
                    "path": request.url.path,
                    "status_code": status_code,
                    "duration_ms": duration_ms,
                },
            )

    app.add_middleware(
        CORSMiddleware,
        allow_origins=[str(origin) for origin in settings.cors_origins],
        allow_credentials=True,
        allow_methods=["GET", "POST", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Authorization", "Content-Type", "X-SurfaceWatch-Request"],
    )

    @app.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": "surfacewatch-api", "check": "live"}

    @app.get("/health/live", tags=["system"])
    def liveness() -> dict[str, str]:
        return {"status": "ok", "service": "surfacewatch-api", "check": "live"}

    @app.get("/health/ready", tags=["system"])
    def readiness() -> dict[str, str]:
        try:
            database_is_ready()
        except SQLAlchemyError as exc:
            logger.warning("Readiness check failed: database unavailable", exc_info=exc)
            raise HTTPException(status_code=503, detail="Database is temporarily unavailable.") from exc
        return {"status": "ok", "service": "surfacewatch-api", "check": "ready"}

    app.include_router(auth.router, prefix=settings.api_prefix)
    app.include_router(projects.router, prefix=settings.api_prefix)
    app.include_router(dashboard.router, prefix=settings.api_prefix)
    app.include_router(scans.router, prefix=settings.api_prefix)
    app.include_router(assets.router, prefix=settings.api_prefix)
    app.include_router(findings.router, prefix=settings.api_prefix)
    app.include_router(reports.router, prefix=settings.api_prefix)
    app.include_router(notifications.router, prefix=settings.api_prefix)
    app.include_router(scheduled_jobs.router, prefix=settings.api_prefix)
    app.include_router(audit.router, prefix=settings.api_prefix)
    app.include_router(changes.router, prefix=settings.api_prefix)
    return app


app = create_app()
