import asyncio
import hashlib
import hmac
import json
import os
import re
import time
from collections import defaultdict, deque
from pathlib import Path
from typing import Any

import httpx
from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel, Field
from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

BASE_DIR = Path(__file__).resolve().parent
HTML_PATH = BASE_DIR / "static" / "index.html"
SESSION_SECRET = os.environ.get("SESSION_SECRET", "")
ADMIN_PASSCODE = os.environ.get("ADMIN_PASSCODE", "")
COOKIE_NAME = "ansh_nx_session"
SESSION_TTL = int(os.environ.get("SESSION_TTL_SECONDS", "43200"))
COOKIE_SECURE = os.environ.get("COOKIE_SECURE", "true").lower() == "true"

if len(SESSION_SECRET) < 32:
    raise RuntimeError("Set SESSION_SECRET to a random value of at least 32 characters.")
if len(ADMIN_PASSCODE) < 12:
    raise RuntimeError("Set ADMIN_PASSCODE to a passcode of at least 12 characters.")

serializer = URLSafeTimedSerializer(SESSION_SECRET, salt="ansh-nx-v1-session-v1")
app = FastAPI(title="ANSH NX V1 Secure Gateway", docs_url=None, redoc_url=None, openapi_url=None)
app.mount("/static", StaticFiles(directory=BASE_DIR / "static"), name="static")

# Lightweight per-process rate limit. Use a shared Redis limiter for multi-instance deployments.
_attempts: dict[str, deque[float]] = defaultdict(deque)
MAX_ATTEMPTS = 8
WINDOW_SECONDS = 300


def client_ip(request: Request) -> str:
    # Do not trust arbitrary X-Forwarded-For headers from the public internet.
    return request.client.host if request.client else "unknown"


def is_authenticated(request: Request) -> bool:
    token = request.cookies.get(COOKIE_NAME)
    if not token:
        return False
    try:
        payload = serializer.loads(token, max_age=SESSION_TTL)
        return payload.get("role") == "owner" and payload.get("v") == 1
    except (BadSignature, SignatureExpired):
        return False


def require_auth(request: Request) -> None:
    if not is_authenticated(request):
        raise HTTPException(status_code=401, detail="Authentication required")


def app_script_sha256() -> str:
    html = HTML_PATH.read_text(encoding="utf-8")
    match = re.search(r'<script type="module">(.*?)</script>', html, flags=re.S)
    if not match:
        raise RuntimeError("Inline application script not found")
    return hashlib.sha256(match.group(1).encode("utf-8")).hexdigest()


APP_SCRIPT_HASH = app_script_sha256()


class LoginBody(BaseModel):
    passcode: str = Field(min_length=1, max_length=256)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    response = await call_next(request)
    response.headers["X-Content-Type-Options"] = "nosniff"
    response.headers["X-Frame-Options"] = "SAMEORIGIN"
    response.headers["Referrer-Policy"] = "no-referrer"
    response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
    response.headers["Cross-Origin-Resource-Policy"] = "same-origin"
    response.headers["Cache-Control"] = "no-store"
    response.headers["Pragma"] = "no-cache"
    response.headers["Content-Security-Policy"] = (
        "default-src 'self'; script-src 'self' 'unsafe-inline' https://static.cloudflareinsights.com; "
        "style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src 'self' https://fonts.gstatic.com data:; "
        "img-src 'self' data: https:; connect-src 'self' https://draw.ar-lottery01.com; "
        "frame-src https://www.raxi3.com https://dkwin10.com https://13bdwin24.com; "
        "object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'self'"
    )
    if request.url.scheme == "https":
        response.headers["Strict-Transport-Security"] = "max-age=31536000; includeSubDomains"
    return response


@app.get("/")
async def home():
    return FileResponse(HTML_PATH, media_type="text/html")


@app.get("/api/health")
async def health():
    return {"status": "ok", "service": "ANSH NX V1"}


@app.get("/api/integrity")
async def integrity():
    return {"sha256": APP_SCRIPT_HASH, "algorithm": "SHA-256"}


@app.get("/api/auth/session")
async def session_status(request: Request):
    return {"authenticated": is_authenticated(request)}


@app.post("/api/auth/verify")
async def verify_passcode(body: LoginBody, request: Request, response: Response):
    ip = client_ip(request)
    now = time.time()
    attempts = _attempts[ip]
    while attempts and now - attempts[0] > WINDOW_SECONDS:
        attempts.popleft()
    if len(attempts) >= MAX_ATTEMPTS:
        raise HTTPException(status_code=429, detail="Too many attempts. Try again later.")
    attempts.append(now)
    if not hmac.compare_digest(body.passcode.encode("utf-8"), ADMIN_PASSCODE.encode("utf-8")):
        # Small fixed delay reduces rapid online guessing; rate limit is the main control.
        await asyncio.sleep(0.35)
        raise HTTPException(status_code=401, detail="Invalid passcode")
    token = serializer.dumps({"role": "owner", "v": 1, "issued": int(now)})
    response = JSONResponse({"authenticated": True})
    response.set_cookie(
        COOKIE_NAME,
        token,
        max_age=SESSION_TTL,
        httponly=True,
        secure=COOKIE_SECURE,
        samesite="strict",
        path="/",
    )
    return response


@app.post("/api/auth/logout")
async def logout():
    response = JSONResponse({"authenticated": False})
    response.delete_cookie(COOKIE_NAME, path="/")
    return response


@app.get("/api/wingo/{market}")
async def wingo_history(market: str, request: Request):
    require_auth(request)
    allowed = {"30S", "1M", "3M", "5M"}
    market = market.upper()
    if market not in allowed:
        raise HTTPException(status_code=400, detail="Unsupported market")
    url = f"https://draw.ar-lottery01.com/WinGo/WinGo_{market}/GetHistoryIssuePage.json?pageNo=1&pageSize=30&t={int(time.time() * 1000)}"
    try:
        async with httpx.AsyncClient(timeout=8.0, follow_redirects=False) as client:
            upstream = await client.get(url, headers={"Accept": "application/json", "User-Agent": "ANSH-NX-V1/1.0"})
            upstream.raise_for_status()
            data: Any = upstream.json()
        if not isinstance(data, dict):
            raise ValueError("Unexpected upstream response")
        return JSONResponse(data, headers={"Cache-Control": "no-store"})
    except (httpx.HTTPError, ValueError, json.JSONDecodeError):
        raise HTTPException(status_code=502, detail="History provider is temporarily unavailable")


@app.get("/{path:path}")
async def spa_fallback(path: str):
    # Do not expose arbitrary filesystem paths.
    if path.startswith("api/") or path.startswith("static/"):
        raise HTTPException(status_code=404)
    return FileResponse(HTML_PATH, media_type="text/html")
