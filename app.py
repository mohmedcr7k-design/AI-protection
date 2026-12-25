from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse
from pydantic import BaseModel, Field

from detector import analyze_request

app = FastAPI(
    title="Sentinel AI",
    description="Defensive website request analysis prototype",
    version="0.1.0",
)

DASHBOARD = Path(__file__).parent / "static" / "index.html"


class RequestEvent(BaseModel):
    method: str = Field(default="GET", max_length=12)
    path: str = Field(default="/", max_length=2048)
    user_agent: str = Field(default="", max_length=512)


@app.get("/", include_in_schema=False)
def home():
    return FileResponse(DASHBOARD)


@app.get("/health")
def health():
    return {"status": "ok"}


@app.post("/analyze")
def analyze(event: RequestEvent):
    """Analyze a submitted sample request and return defensive indicators."""
    return analyze_request(
        method=event.method,
        path=event.path,
        user_agent=event.user_agent,
    )
