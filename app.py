import re
import sqlite3
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Query, status
from fastapi.responses import FileResponse
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field

import auth_store
from detector import analyze_request
from event_store import initialize_store, list_events, save_event

app = FastAPI(
    title="Sentinel AI",
    description="Defensive website request analysis prototype",
    version="0.3.0",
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
    return {"status": "ok", "version": "0.3.0"}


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
