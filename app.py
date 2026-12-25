from pathlib import Path

from fastapi import FastAPI, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from detector import analyze_request
from event_store import initialize_store, list_events, save_event

app = FastAPI(
    title="Sentinel AI",
    description="Defensive website request analysis prototype",
    version="0.2.0",
)

DASHBOARD = Path(__file__).parent / "static" / "index.html"
initialize_store()


class RequestEvent(BaseModel):
    method: str = Field(default="GET", max_length=12)
    path: str = Field(default="/", max_length=2048)
    user_agent: str = Field(default="", max_length=512)


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(DASHBOARD)


@app.get("/health")
def health():
    return {"status": "ok", "version": "0.2.0"}


@app.get("/events")
def events(limit: int = Query(default=20, ge=1, le=100)):
    """Return recent minimal event summaries; request data is not stored."""
    return {"events": list_events(limit)}


@app.post("/analyze")
def analyze(event: RequestEvent):
    """Analyze a submitted sample request and record a minimal summary."""
    result = analyze_request(
        method=event.method,
        path=event.path,
        user_agent=event.user_agent,
    )
    save_event(event.method, result)
    return result
