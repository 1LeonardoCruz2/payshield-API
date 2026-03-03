"""
PayShield Commander — REST API & Dashboard.

A modern API for Thales PayShield 10K HSM key management operations.

Endpoints:
    GET  /                  Dashboard UI
    GET  /checkconnection   HSM health check (NO command)
    GET  /log               Application log viewer
    GET  /generateKey       Generate symmetric key (A0)
    GET  /exportKey         Export key as keyblock (A8)
    GET  /importKey         Import keyblock (A6)
    GET  /docs              OpenAPI / Swagger documentation
"""

import uvicorn
from contextlib import asynccontextmanager
from pathlib import Path

from fastapi import FastAPI, Query, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse
from fastapi.templating import Jinja2Templates

from config.logger import get_logger, setup_logging
from config.settings import (
    CONFIG_DIR,
    KEY_TYPE_PARAMS,
    LOG_FILE,
    SERVER_HOST,
    SERVER_PORT,
    SSL_CERTFILE,
    SSL_KEYFILE,
)
from engine.commands import check_connection, generate_key, export_key, import_key
from engine.error_codes import PayShieldError

# ──────────────────────────────────────────────
# Setup
# ──────────────────────────────────────────────
setup_logging()
logger = get_logger(__name__)


# ──────────────────────────────────────────────
# Lifecycle
# ──────────────────────────────────────────────

@asynccontextmanager
async def lifespan(app: FastAPI):
    logger.info("═══ PayShield Commander — Starting ═══")
    yield
    logger.info("═══ PayShield Commander — Shutting down ═══")


# ──────────────────────────────────────────────
# FastAPI App
# ──────────────────────────────────────────────

app = FastAPI(
    title="PayShield Commander",
    description="REST API for Thales PayShield 10K HSM — key generation, export, import & diagnostics",
    version="1.0.0",
    lifespan=lifespan,
)

templates = Jinja2Templates(directory=str(CONFIG_DIR))


# ──────────────────────────────────────────────
# Dashboard
# ──────────────────────────────────────────────

@app.get("/", response_class=HTMLResponse, tags=["Dashboard"])
async def dashboard(request: Request):
    """Serve the web dashboard."""
    return templates.TemplateResponse("index.html", {"request": request})


# ──────────────────────────────────────────────
# System
# ──────────────────────────────────────────────

@app.get("/checkconnection", tags=["System"])
async def check_connection_endpoint():
    """
    Check HSM connectivity (NO command).

    Returns firmware version, error code, TCP sockets, and connection status.
    """
    try:
        return check_connection()
    except Exception as exc:
        logger.error("Connection check failed: %s", exc)
        return JSONResponse(status_code=500, content={"success": False, "error": str(exc)})


@app.get("/log", tags=["System"], response_class=PlainTextResponse)
async def get_log(lines: int = Query(default=200, description="Number of log lines to return")):
    """Return the last N lines of the application log."""
    try:
        if Path(LOG_FILE).exists():
            with open(LOG_FILE, "r", encoding="utf-8") as f:
                all_lines = f.readlines()
            return "".join(all_lines[-lines:])
        return "No log file found."
    except Exception as exc:
        return f"Error reading log: {exc}"


# ──────────────────────────────────────────────
# Key Operations
# ──────────────────────────────────────────────

@app.get("/generateKey", tags=["Keys"])
async def generate_key_endpoint(
    key_type: str = Query(description="Key type: BDK, ZPK, ZEK, ZAK, or LMK"),
    quantity: int = Query(default=1, ge=1, le=100, description="Number of keys to generate"),
    prefix: str = Query(default="", description="Optional name prefix for generated keys"),
):
    """
    Generate one or more symmetric keys using the A0 command.

    Each key is returned with its encrypted value (under LMK) and Key Check Value (KCV).
    """
    key_type = key_type.upper()
    if key_type not in KEY_TYPE_PARAMS:
        return JSONResponse(status_code=400, content={
            "success": False,
            "error": f"Invalid key type '{key_type}'. Valid: {', '.join(KEY_TYPE_PARAMS.keys())}",
        })

    params = KEY_TYPE_PARAMS[key_type]
    results = []

    for i in range(quantity):
        name = f"{prefix or key_type}{i}" if quantity > 1 else (prefix or key_type)
        try:
            hsm_result = generate_key(key_usage=params["Key_Usage"], mode=params["mode"])
            results.append({
                "name": name,
                "key": hsm_result["key"],
                "kcv": hsm_result["kcv"],
                "error_code": hsm_result["error_code"],
                "status": "ok",
            })
        except Exception as exc:
            results.append({"name": name, "status": "error", "error": str(exc)})

    if quantity == 1:
        return JSONResponse(content={"success": results[0]["status"] == "ok", **results[0]})

    ok_count = sum(1 for r in results if r["status"] == "ok")
    return JSONResponse(content={
        "success": ok_count == quantity,
        "total": quantity,
        "generated": ok_count,
        "keys": results,
    })


@app.get("/exportKey", tags=["Keys"])
async def export_key_endpoint(
    key: str = Query(description="Key encrypted under LMK"),
    mode: str = Query(default="KEYBLOCK", description="Export mode: KEYBLOCK or LEGACY"),
):
    """
    Export a key as a TR-31 keyblock using the A8 command.
    """
    try:
        result = export_key(key=key, mode=mode)
        return JSONResponse(content=result)
    except Exception as exc:
        logger.exception("Export failed")
        return JSONResponse(status_code=500, content={"success": False, "error": str(exc)})


@app.get("/importKey", tags=["Keys"])
async def import_key_endpoint(
    key: str = Query(description="Keyblock to import"),
    kcv: str = Query(default="", description="Expected KCV for verification"),
    key_usage: str = Query(default="B0", description="Key usage code (B0, 72, 22, M3, 52)"),
):
    """
    Import a keyblock into the HSM using the A6 command.

    Optionally verifies the Key Check Value (KCV) after import.
    """
    try:
        result = import_key(key=key, kcv=kcv, key_usage=key_usage)
        return JSONResponse(content=result)
    except Exception as exc:
        logger.exception("Import failed")
        return JSONResponse(status_code=500, content={"success": False, "error": str(exc)})


# ──────────────────────────────────────────────
# Error Handler
# ──────────────────────────────────────────────

@app.exception_handler(PayShieldError)
async def payshield_error_handler(request: Request, exc: PayShieldError):
    """Handle PayShield-specific errors with structured response."""
    return JSONResponse(status_code=400, content={
        "success": False,
        "error_code": exc.code,
        "message": exc.message,
    })


# ──────────────────────────────────────────────
# Entrypoint
# ──────────────────────────────────────────────

if __name__ == "__main__":
    ssl_key = str(SSL_KEYFILE)
    ssl_cert = str(SSL_CERTFILE)

    if Path(ssl_key).exists() and Path(ssl_cert).exists():
        logger.info("Starting HTTPS server on %s:%s", SERVER_HOST, SERVER_PORT)
        uvicorn.run(
            "app:app", host=SERVER_HOST, port=SERVER_PORT,
            ssl_keyfile=ssl_key, ssl_certfile=ssl_cert,
            log_level="info",
        )
    else:
        logger.info("Starting HTTP server on %s:%s", SERVER_HOST, SERVER_PORT)
        uvicorn.run(
            "app:app", host=SERVER_HOST, port=SERVER_PORT,
            log_level="info",
        )
