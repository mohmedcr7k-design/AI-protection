from fastapi.testclient import TestClient

import event_store
from app import app


def test_health_endpoint():
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_analyze_records_minimal_event_and_events_endpoint(tmp_path, monkeypatch):
    monkeypatch.setattr(event_store, "DB_PATH", tmp_path / "api-test.db")
    event_store.initialize_store()

    with TestClient(app) as client:
        analyzed = client.post(
            "/analyze",
            json={
                "method": "GET",
                "path": "/?token=do-not-store",
                "user_agent": "private-test-agent",
            },
        )
        assert analyzed.status_code == 200

        response = client.get("/events?limit=10")

    assert response.status_code == 200
    payload = response.json()
    assert len(payload["events"]) == 1
    event = payload["events"][0]
    assert event["method"] == "GET"
    assert "path" not in event
    assert "user_agent" not in event
    assert "do-not-store" not in response.text
    assert "private-test-agent" not in response.text


def test_events_rejects_out_of_range_limit():
    with TestClient(app) as client:
        response = client.get("/events?limit=1000")
    assert response.status_code == 422
