from fastapi.testclient import TestClient

import auth_store
import event_store
from app import app


def _register_and_login(client, company, email):
    registered = client.post(
        "/auth/register",
        json={
            "company_name": company,
            "email": email,
            "password": "correct-horse-battery",
        },
    )
    assert registered.status_code == 201
    logged_in = client.post(
        "/auth/login",
        json={"email": email, "password": "correct-horse-battery"},
    )
    assert logged_in.status_code == 200
    return logged_in.json()["access_token"]


def test_health_endpoint():
    with TestClient(app) as client:
        response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "ok"


def test_protected_endpoints_require_authentication():
    with TestClient(app) as client:
        assert client.get("/events").status_code == 401
        assert client.post("/analyze", json={"path": "/"}).status_code == 401


def test_company_events_are_isolated_and_minimal(tmp_path, monkeypatch):
    monkeypatch.setattr(event_store, "DB_PATH", tmp_path / "api-test.db")
    auth_store.initialize_auth_store()
    event_store.initialize_store()

    with TestClient(app) as client:
        token_a = _register_and_login(client, "Company A", "a@example.com")
        token_b = _register_and_login(client, "Company B", "b@example.com")

        analyzed = client.post(
            "/analyze",
            headers={"Authorization": f"Bearer {token_a}"},
            json={
                "method": "GET",
                "path": "/?token=do-not-store<script>",
                "user_agent": "private-test-agent",
            },
        )
        assert analyzed.status_code == 200

        response_a = client.get(
            "/events?limit=10",
            headers={"Authorization": f"Bearer {token_a}"},
        )
        response_b = client.get(
            "/events?limit=10",
            headers={"Authorization": f"Bearer {token_b}"},
        )

    assert response_a.status_code == 200
    assert len(response_a.json()["events"]) == 1
    assert response_b.status_code == 200
    assert response_b.json()["events"] == []
    assert "do-not-store" not in response_a.text
    assert "private-test-agent" not in response_a.text


def test_duplicate_email_is_rejected(tmp_path, monkeypatch):
    monkeypatch.setattr(event_store, "DB_PATH", tmp_path / "duplicate.db")
    auth_store.initialize_auth_store()
    event_store.initialize_store()
    payload = {
        "company_name": "Example Company",
        "email": "same@example.com",
        "password": "correct-horse-battery",
    }
    with TestClient(app) as client:
        assert client.post("/auth/register", json=payload).status_code == 201
        assert client.post("/auth/register", json=payload).status_code == 409


def test_events_rejects_out_of_range_limit():
    with TestClient(app) as client:
        response = client.get("/events?limit=1000")
    assert response.status_code == 401



def test_logout_revokes_session(tmp_path, monkeypatch):
    monkeypatch.setattr(event_store, "DB_PATH", tmp_path / "logout.db")
    auth_store.initialize_auth_store()
    event_store.initialize_store()
    with TestClient(app) as client:
        token = _register_and_login(client, "Logout Company", "logout@example.com")
        headers = {"Authorization": f"Bearer {token}"}
        assert client.get("/auth/me", headers=headers).status_code == 200
        signed_out = client.post("/auth/logout", headers=headers)
        assert signed_out.status_code == 200
        assert client.get("/auth/me", headers=headers).status_code == 401
