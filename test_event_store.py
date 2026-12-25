import event_store


def test_event_store_saves_only_minimal_summary(tmp_path, monkeypatch):
    monkeypatch.setattr(event_store, "DB_PATH", tmp_path / "test.db")
    event_store.initialize_store()

    event_store.save_event(
        "get",
        {
            "risk_level": "high",
            "suspicious": True,
            "findings": [{"type": "possible_xss", "severity": "high"}],
        },
    )

    events = event_store.list_events()
    assert len(events) == 1
    assert events[0]["method"] == "GET"
    assert events[0]["risk_level"] == "high"
    assert events[0]["finding_types"] == ["possible_xss"]
    assert "path" not in events[0]
    assert "user_agent" not in events[0]


def test_event_limit_is_capped(tmp_path, monkeypatch):
    monkeypatch.setattr(event_store, "DB_PATH", tmp_path / "test.db")
    event_store.initialize_store()
    for _ in range(3):
        event_store.save_event("GET", {"risk_level": "low", "suspicious": False, "findings": []})
    assert len(event_store.list_events(2)) == 2
