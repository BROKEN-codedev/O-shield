"""Loopback dashboard and API for built-in observation fixtures."""

from pathlib import Path

from fastapi import FastAPI, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, JSONResponse

from api.limits import ScanRequestLimits
from api.routes.scans import router
from scanner.validators import UnknownScenario

_DASHBOARD = Path(__file__).resolve().parent.parent / "frontend"
_PUBLIC_ASSETS = {"app.js", "styles.css", "api-docs.js", "fixture-deadline.js"}
_DOCUMENT_HEADERS = {
    "Content-Security-Policy": (
        "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
    ),
    "Referrer-Policy": "no-referrer",
    "X-Content-Type-Options": "nosniff",
}

app = FastAPI(
    title="O-Shield",
    version="0.2.0",
    description="Offline website configuration analysis using built-in fixtures.",
    docs_url=None,
    redoc_url=None,
    openapi_url="/api/openapi.json",
)
app.add_middleware(ScanRequestLimits)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=["127.0.0.1", "localhost"])
app.include_router(router)


@app.exception_handler(RequestValidationError)
async def invalid_request(_request: Request, _error: RequestValidationError) -> JSONResponse:
    # Request validation details may include submitted keys and values.
    return JSONResponse(
        status_code=422,
        content={"detail": "Invalid request. Send only the expected fixture scenario fields."},
    )


@app.exception_handler(UnknownScenario)
async def unknown_scenario(_request: Request, _error: UnknownScenario) -> JSONResponse:
    return JSONResponse(status_code=404, content={"detail": "Unknown fixture scenario."})


@app.get("/", include_in_schema=False)
def dashboard() -> FileResponse:
    return FileResponse(_DASHBOARD / "index.html", headers=_DOCUMENT_HEADERS)


@app.get("/docs", include_in_schema=False)
def api_docs() -> FileResponse:
    return FileResponse(_DASHBOARD / "api.html", headers=_DOCUMENT_HEADERS)


@app.get("/assets/{asset_name}", include_in_schema=False)
def asset(asset_name: str) -> FileResponse:
    if asset_name not in _PUBLIC_ASSETS:
        raise HTTPException(status_code=404, detail="Asset not found.")
    return FileResponse(
        _DASHBOARD / asset_name,
        headers={"X-Content-Type-Options": "nosniff"},
    )
