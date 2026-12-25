from detector import analyze_request


def test_normal_request_is_low_risk():
    result = analyze_request("GET", "/about")
    assert result["risk_level"] == "low"
    assert result["suspicious"] is False


def test_xss_indicator_is_detected():
    result = analyze_request("GET", "/?q=%3Cscript%3Ealert(1)%3C/script%3E")
    assert result["suspicious"] is True
    assert any(
        finding["type"] == "possible_xss"
        for finding in result["findings"]
    )


def test_sql_injection_indicator_is_detected():
    result = analyze_request("GET", "/items?id=1%20UNION%20SELECT%20name")
    assert any(
        finding["type"] == "possible_sql_injection"
        for finding in result["findings"]
    )
