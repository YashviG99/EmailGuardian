from fastapi.testclient import TestClient
from emailguardian.api import app

def test_register_login_history_and_delete(monkeypatch):
    monkeypatch.setenv("AUTH_SECRET","test-auth-secret-0123456789-abcdefghijklmnopqrstuvwxyz")
    with TestClient(app) as client:
        register=client.post("/auth/register",json={"email":"test-user@example.test","password":"long-test-password-123"})
        assert register.status_code==200,register.text
        token=register.json()["access_token"]
        headers={"Authorization":f"Bearer {token}"}
        assert client.get("/me",headers=headers).status_code==200
        scan=client.post("/emails/analyze",headers=headers,json={"subject":"test","body":"please verify your password now"})
        assert scan.status_code==200,scan.text
        history=client.get("/history",headers=headers)
        assert history.status_code==200 and len(history.json())>=1
        scan_id=history.json()[0]["id"]
        assert client.get(f"/reports/{scan_id}",headers=headers).status_code==200
        assert client.delete(f"/history/{scan_id}",headers=headers).status_code==200
        assert client.delete("/account",headers=headers).status_code==200
        assert client.get("/me",headers=headers).status_code==401

def test_ai_endpoint_redacts_external_evidence_and_rejects_body(monkeypatch):
    import asyncio
    import emailguardian.services.llm as llm
    seen={}
    async def fake(payload):
        seen.update(payload);return {"available":False,"mode":"deterministic_fallback","result":{"summary":"fallback"}}
    monkeypatch.setattr(llm,'explain_with_llm',fake)
    monkeypatch.setenv("AUTH_SECRET","test-auth-secret-0123456789-abcdefghijklmnopqrstuvwxyz")
    with TestClient(app) as client:
        reg=client.post('/auth/register',json={"email":"ai-user@example.test","password":"long-test-password-456"})
        headers={"Authorization":f"Bearer {reg.json()['access_token']}"}
        payload={"classification":"Suspicious","risk_score":60,"risk_level":"High","uncertainty":"Moderate","evidence":[{"category":"url","indicator":"url_reputation","severity":"high","detail":"https://evil.example/login contact analyst@evil.example"}],"signals":{},"recommendations":["Do not visit https://evil.example/login"]}
        response=client.post('/ai/explain',headers=headers,json=payload)
        assert response.status_code==200
        assert 'https://evil.example' not in seen['evidence'][0]['detail']
        assert 'analyst@evil.example' not in seen['evidence'][0]['detail']
        assert 'https://evil.example' not in seen['recommendations'][0]
        payload['body']='raw private email body'
        assert client.post('/ai/explain',headers=headers,json=payload).status_code==422
        assert client.delete('/account',headers=headers).status_code==200


def test_attachment_hash_lookup_requires_consent_and_never_uploads_bytes(monkeypatch):
    monkeypatch.setenv("AUTH_SECRET","test-auth-secret-0123456789-abcdefghijklmnopqrstuvwxyz")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY",raising=False)
    with TestClient(app) as client:
        reg=client.post('/auth/register',json={"email":"hash-user@example.test","password":"long-test-password-789"})
        headers={"Authorization":f"Bearer {reg.json()['access_token']}"}
        sha="a"*64
        assert client.post('/attachments/reputation',headers=headers,json={"sha256":sha}).status_code==400
        response=client.post('/attachments/reputation',headers=headers,json={"sha256":sha,"confirm_external_submission":True})
        assert response.status_code==200 and response.json()['status']=='not_configured'
        assert client.delete('/account',headers=headers).status_code==200

def test_email_scan_external_url_reputation_requires_login():
    with TestClient(app) as client:
        response=client.post('/emails/analyze',json={"subject":"test","body":"Visit https://example.test","external_url_reputation":True})
        assert response.status_code==401
