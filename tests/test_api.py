from fastapi.testclient import TestClient
from emailguardian.api import app

client=TestClient(app)

def test_health():
    response=client.get("/health")
    assert response.status_code==200
    assert response.json()["status"]=="ok"

def test_analyze_email():
    response=client.post("/emails/analyze",json={"subject":"Urgent","body":"Verify your password immediately"})
    assert response.status_code==200
    data=response.json()
    assert 0 <= data["risk_score"] <= 100
    assert "disclaimer" in data

def test_url_endpoint_rejects_missing_url():
    response=client.post("/urls/analyze",json={})
    assert response.status_code==400

def test_eml_upload_static_attachment_inspection():
    from email.message import EmailMessage
    msg=EmailMessage();msg['Subject']='Invoice';msg['From']='sender@example.test';msg.set_content('Please review the attached invoice.')
    msg.add_attachment(b'MZ'+b'0'*128,maintype='application',subtype='octet-stream',filename='invoice.pdf')
    response=client.post('/emails/upload',files={'file':('sample.eml',msg.as_bytes(),'message/rfc822')})
    assert response.status_code==200,response.text
    attachments=response.json()['components']['attachments']
    assert attachments and 'extension_signature_mismatch' in attachments[0]['findings']
