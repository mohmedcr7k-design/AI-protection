import hmac
import os
import re
import sqlite3
from pathlib import Path

from fastapi import Depends, FastAPI, Header, HTTPException, Query, status
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, ConfigDict, Field

import auth_store
from detector import analyze_request
from event_store import initialize_store, list_events, save_event

app = FastAPI(
    title="Sentinel AI",
    description="Defensive website request analysis prototype",
    version="0.4.0",
)

DASHBOARD = Path(__file__).parent / "static" / "index.html"
bearer_scheme = HTTPBearer(auto_error=False)

# Create identity tables first because security_events references tenants.
auth_store.initialize_auth_store()
initialize_store()


class RequestEvent(BaseModel):
    method: str = Field(default="GET", max_length=12)
    path: str = Field(default="/", max_length=2048)
    user_agent: str = Field(default="", max_length=512)


class SiteIngestEvent(BaseModel):
    """Minimal metadata sent by a trusted server-side site integration."""

    method: str = Field(min_length=1, max_length=12)
    route_category: str = Field(min_length=1, max_length=8)
    response_status: int = Field(ge=100, le=599)
    finding_types: list[str] = Field(default_factory=list)

    model_config = ConfigDict(extra="forbid")


class RegisterRequest(BaseModel):
    company_name: str = Field(min_length=2, max_length=120)
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=12, max_length=128)


class LoginRequest(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    password: str = Field(min_length=1, max_length=128)


def current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
):
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Authentication required",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user = auth_store.get_user_for_token(credentials.credentials)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired session",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return user


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(DASHBOARD)


@app.get("/health")
def health():
    return {"status": "ok", "version": "0.4.0"}


@app.post("/auth/register", status_code=status.HTTP_201_CREATED)
def register(payload: RegisterRequest):
    email = payload.email.strip().lower()
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", email):
        raise HTTPException(status_code=422, detail="Enter a valid email address")
    try:
        user = auth_store.create_account(
            payload.company_name, email, payload.password
        )
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="An account with this email already exists")
    return {"user": user}


@app.post("/auth/login")
def login(payload: LoginRequest):
    if not re.fullmatch(r"[^\s@]+@[^\s@]+\.[^\s@]+", payload.email.strip()):
        raise HTTPException(status_code=401, detail="Invalid email or password")
    session = auth_store.create_session(payload.email, payload.password)
    if session is None:
        raise HTTPException(
            status_code=401,
            detail="Invalid email or password",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return session


@app.get("/auth/me")
def me(user: dict = Depends(current_user)):
    return {"user": user}


@app.post("/auth/logout")
def logout(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    user: dict = Depends(current_user),
):
    auth_store.revoke_session(credentials.credentials)
    return {"status": "signed_out"}


@app.get("/events")
def events(
    limit: int = Query(default=20, ge=1, le=100),
    user: dict = Depends(current_user),
):
    """Return only the authenticated company's minimal event summaries."""
    return {"events": list_events(user["tenant_id"], limit)}


@app.post("/ingest", status_code=status.HTTP_202_ACCEPTED)
def ingest_site_event(
    event: SiteIngestEvent,
    x_sentinel_key: str | None = Header(default=None, alias="X-Sentinel-Key"),
):
    """Accept minimal site telemetry using a server-side, tenant-scoped secret."""
    expected_key = os.environ.get("SENTINEL_INGEST_API_KEY", "")
    tenant_id = os.environ.get("SENTINEL_INGEST_TENANT_ID", "")

    # Fail closed when the integration has not been explicitly configured.
    if len(expected_key) < 32 or not tenant_id:
        raise HTTPException(
            status_code=503,
            detail="Site event ingestion is not configured",
        )
    if not x_sentinel_key or not hmac.compare_digest(x_sentinel_key, expected_key):
        raise HTTPException(
            status_code=401,
            detail="Invalid ingestion credentials",
            headers={"WWW-Authenticate": "Bearer"},
        )

    allowed_categories = {"home", "page", "api"}
    if event.route_category not in allowed_categories:
        raise HTTPException(status_code=422, detail="Invalid route category")
    if len(event.finding_types) > 8:
        raise HTTPException(status_code=422, detail="Too many finding types")

    severity_by_type = {
        "possible_sql_injection": "high",
        "possible_xss": "high",
        "possible_path_traversal": "medium",
        "unusual_http_method": "low",
    }
    if any(item not in severity_by_type for item in event.finding_types):
        raise HTTPException(status_code=422, detail="Unsupported finding type")

    method = event.method.strip().upper()
    if not re.fullmatch(r"[A-Z-]{1,12}", method):
        raise HTTPException(status_code=422, detail="Invalid HTTP method")

    finding_types = list(dict.fromkeys(event.finding_types))
    findings = [
        {"type": item, "severity": severity_by_type[item]}
        for item in finding_types
    ]
    if method not in {"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"}:
        if "unusual_http_method" not in finding_types:
            findings.append({
                "type": "unusual_http_method",
                "severity": "low",
            })

    risk = (
        "high"
        if any(item["severity"] == "high" for item in findings)
        else "medium"
        if findings
        else "low"
    )
    analysis = {
        "risk_level": risk,
        "suspicious": bool(findings),
        "findings": findings,
    }
    save_event(
        tenant_id,
        method,
        analysis,
        route_category=event.route_category,
        response_status=event.response_status,
    )
    return {"status": "accepted"}


@app.post("/analyze")
def analyze(event: RequestEvent, user: dict = Depends(current_user)):
    """Analyze a sample request and save its summary to this tenant only."""
    result = analyze_request(
        method=event.method,
        path=event.path,
        user_agent=event.user_agent,
    )
    save_event(user["tenant_id"], event.method, result)
    return result
