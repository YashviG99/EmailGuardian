from emailguardian.intelligence.url import analyze_url
from emailguardian.intelligence.sender import analyze_sender
from emailguardian.intelligence.headers import analyze_headers
from emailguardian.risk import assess_email

def test_ip_url_flagged():
    result=analyze_url("http://192.0.2.1/login")
    assert result["score"] >= 25
    assert result["findings"]

def test_reply_to_mismatch():
    result=analyze_sender("Finance <finance@example.com>","attacker@evil.test")
    assert result["score"] >= 25

def test_header_auth_fail():
    result=analyze_headers({"Authentication-Results":"mx.test; spf=fail; dkim=pass; dmarc=fail"})
    assert result["score"] == 0
    assert result["status"] == "unverified_user_supplied_headers"
    assert all(item["severity"] == "low" for item in result["findings"])

def test_risk_includes_uncertainty_without_context():
    result=assess_email("Urgent","Verify your password immediately")
    assert 0 <= result["risk_score"] <= 100
    assert result["uncertainty"] == "High"
    assert result["recommendations"]

def test_clean_email_not_certified_safe():
    result=assess_email("Meeting notes","Hello, see you tomorrow.")
    assert "does not prove" in result["disclaimer"]
