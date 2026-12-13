from __future__ import annotations

from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse

from app.api.routes import router
from app.config import get_settings
from app.db.session import init_db


@asynccontextmanager
async def lifespan(_app: FastAPI):
    init_db()
    yield


def create_app() -> FastAPI:
    settings = get_settings()
    app = FastAPI(
        title="Rider Recruitment Data Security & Compliance Service (Task 5/5)",
        version="1.0.0",
        description=(
            "Field-level AES-256-GCM PII Vault with KMS key rotation, Chinese/foreign PII redactor SDK, "
            "5-role RBAC + city/station scoping, SHA-256 hash-chained tamper-evident audit logs, "
            "PIPL retention/consent/rights workflows — aligned with Shared Interface Contract v1."
        ),
        lifespan=lifespan,
    )

    @app.exception_handler(HTTPException)
    async def http_exception_handler(_request: Request, exc: HTTPException) -> JSONResponse:
        if isinstance(exc.detail, dict) and "code" in exc.detail and "message" in exc.detail:
            payload = {"code": str(exc.detail["code"]), "message": str(exc.detail["message"])}
        else:
            payload = {"code": f"HTTP_{exc.status_code}", "message": str(exc.detail)}
        return JSONResponse(status_code=exc.status_code, content=payload)

    @app.exception_handler(RequestValidationError)
    async def validation_exception_handler(_request: Request, exc: RequestValidationError) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            content={"code": "VALIDATION_ERROR", "message": str(exc.errors())},
        )

    @app.get("/health", tags=["system"])
    def health() -> dict[str, str]:
        return {"status": "ok", "service": settings.app_name}

    app.include_router(router)
    return app


app = create_app()
