import os
import pandas as pd
from emailguardian.datasets import prepare_dataset,split_dataset
from emailguardian.intelligence.bec import analyze_bec
from emailguardian.security.attachments import inspect_attachment
from emailguardian.security.auth import hash_password,verify_password,create_token,decode_token
from emailguardian.monitoring.drift import psi
from emailguardian.risk import assess_email

def test_email_dataset_normalization_and_campaign_split():
    df=pd.DataFrame([
      {"label":"phishing","subject":"Urgent payment","body":"send money now","campaign_id":"p1"},
      {"label":"phishing","subject":"Urgent payment","body":"send money now","campaign_id":"p2"},
      {"label":"legitimate","subject":"Meeting","body":"see you monday","campaign_id":"l1"},
      {"label":"legitimate","subject":"Lunch","body":"meet at noon","campaign_id":"l2"},
      {"label":"phishing","subject":"Invoice","body":"wire transfer today","campaign_id":"p3"},
      {"label":"legitimate","subject":"Project","body":"attached project notes","campaign_id":"l3"},
    ])
    prepared=prepare_dataset(df,near_duplicate_threshold=None)
    assert set(prepared.target)=={0,1}
    tr,te,strategy=split_dataset(prepared,test_size=.33)
    assert strategy=="campaign_group_split"
    assert set(prepared.iloc[tr].campaign_id).isdisjoint(set(prepared.iloc[te].campaign_id))

def test_bec_detection():
    out=analyze_bec("Please urgently change the bank account and wire transfer today.")
    assert out["possible_bec"]

def test_attachment_static_analysis():
    out=inspect_attachment("invoice.pdf",b"MZ"+b"0"*100)
    assert "extension_signature_mismatch" in out["findings"]
    assert "sha256" in out

def test_password_hashing_and_token(monkeypatch):
    encoded=hash_password("correct horse battery staple")
    assert verify_password("correct horse battery staple",encoded)
    assert not verify_password("wrong password",encoded)
    monkeypatch.setenv("AUTH_SECRET","test-secret-that-is-long-enough-123456")
    token=create_token("42","user",60)
    assert decode_token(token)["sub"]=="42"

def test_drift_psi_detects_shift():
    ref=list(range(100)); cur=list(range(500,600))
    assert psi(ref,cur)>0.1

def test_risk_includes_attachment_and_bec_evidence():
    out=assess_email("Urgent payment","Please wire transfer today",attachments=[{"risk":"high","findings":["potentially_executable_extension"]}])
    assert any(x["category"]=="attachment" for x in out["evidence"])
    assert "attachment" in out["signals"]

def test_sms_artifacts_are_not_loaded_as_email_model(monkeypatch):
    from emailguardian.ml import LegacyMLPredictor
    predictor=LegacyMLPredictor()
    assert not predictor.available
    assert "email-trained model" in predictor.load_error

def test_guardianrisk_flags_ml_dl_disagreement():
    result=assess_email('Notice','Please review this message',model_outputs={
      'ml':{'available':True,'prediction':'Malicious','malicious_score':.9},
      'dl':{'available':True,'predictions':{'lstm':{'prediction':'Legitimate','malicious_score':.1}}}
    })
    assert result['model_conflicts']
    assert result['uncertainty']=='High'

def test_header_mismatch_indicators_are_unverified():
    from emailguardian.intelligence.headers import analyze_headers
    result=analyze_headers({'From':'billing@company.test','Reply-To':'attacker@evil.test','Return-Path':'bounce@other.test','Received':'from relay.example by mx.example','Message-ID':'<abc@elsewhere.test>'})
    assert result['status']=='unverified_user_supplied_headers'
    assert any('mismatch' in x['indicator'] for x in result['findings'])

def test_external_url_validation_blocks_local_targets():
    from emailguardian.security.url_validation import validate_external_url
    assert validate_external_url('http://127.0.0.1/admin')[0] is False
    assert validate_external_url('http://localhost/login')[0] is False
    assert validate_external_url('javascript:alert(1)')[0] is False
    assert validate_external_url('https://example.com/path')[0] is True

def test_campaign_clusters_are_disjoint_transitive_components():
    from emailguardian.intelligence.campaigns import cluster_messages
    rows=[{'scan_id':1,'subject':'invoice payment','body':'wire transfer'},
          {'scan_id':2,'subject':'invoice payment','body':'wire transfer please'},
          {'scan_id':3,'subject':'invoice payment','body':'wire transfer urgently'},
          {'scan_id':4,'subject':'family dinner','body':'see you sunday'}]
    result=cluster_messages(rows,threshold=.5)
    members=[m for c in result['clusters'] for m in c['members']]
    assert len(members)==len(set(members))

def test_model_registry_requires_human_approval_and_checksums(tmp_path,monkeypatch):
    import emailguardian.model_registry as registry
    monkeypatch.setattr(registry,'REGISTRY',tmp_path/'registry.json')
    artifact=tmp_path/'model.pkl';artifact.write_bytes(b'test model artifact')
    row=registry.register('email-threat-ml',str(artifact))
    assert row['status']=='candidate'
    import pytest
    with pytest.raises(ValueError):registry.promote('email-threat-ml',row['version'],'')
    promoted=registry.promote('email-threat-ml',row['version'],'reviewer@example.test')
    assert promoted['active']==row['version']
    artifact.write_bytes(b'modified')
    with pytest.raises(ValueError):registry.promote('email-threat-ml',row['version'],'reviewer@example.test')

def test_sender_display_name_impersonation_indicator():
    from emailguardian.intelligence.sender import analyze_sender
    result=analyze_sender('Microsoft Support <attacker@lookalike.example>')
    assert any('Display name references microsoft' in x for x in result['findings'])

def test_ai_schema_rejects_raw_email_body():
    import pytest
    from pydantic import ValidationError
    from emailguardian.schemas import AIExplainRequest
    with pytest.raises(ValidationError):
        AIExplainRequest.model_validate({'classification':'Suspicious','risk_score':50,'risk_level':'Elevated','uncertainty':'High','body':'private raw email body'})

def test_structured_email_features_capture_subject_sender_and_urls():
    import pandas as pd
    from emailguardian.features import add_structured_features
    frame=add_structured_features(pd.DataFrame([{'subject':'Urgent invoice','body':'Verify your password now!','sender':'Support <a@gmail.com>','reply_to':'reply@evil.test','urls':['https://bit.ly/login']}]))
    row=frame.iloc[0]
    assert row['url_count']==1
    assert row['has_shortener']==1
    assert row['sender_is_free_mail']==1
    assert row['reply_to_domain_mismatch']==1
    assert row['urgency_count']>=1 and row['credential_count']>=1

def test_email_csv_schema_aliases_and_chronological_holdout(tmp_path):
    from emailguardian.datasets import load_email_dataset,prepare_dataset,split_dataset
    path=tmp_path/'source.csv'
    pd.DataFrame([
      {'Email Type':'Phishing Email','Email Text':f'Urgent verify your account reference {i}','Subject':f'Alert {i}','Date':f'2026-01-{i:02d}T10:00:00Z','template_id':f'p{i}'} if i%2 else
      {'Email Type':'Safe Email','Email Text':f'Meeting notes for the project reference {i}','Subject':f'Meeting {i}','Date':f'2026-01-{i:02d}T10:00:00Z','template_id':f'l{i}'}
      for i in range(1,11)
    ]).to_csv(path,index=False)
    prepared=prepare_dataset(load_email_dataset(path),near_duplicate_threshold=None)
    assert set(prepared.target)=={0,1}
    _,_,strategy=split_dataset(prepared,test_size=.2)
    assert strategy=='time_based_split'

def test_user_supplied_authentication_headers_are_not_trusted_but_mta_results_are():
    from emailguardian.risk import assess_email
    untrusted=assess_email('Hello','A normal meeting update',headers={'Authentication-Results':'mx.example; spf=fail; dkim=fail; dmarc=fail'})
    assert untrusted['signals'].get('trusted_authentication') is None
    assert not any(x['category']=='trusted_authentication' for x in untrusted['evidence'])
    verified={'trusted_transport_context_supplied':True,'spf':{'status':'fail'},'dkim':{'status':'pass'},'dmarc':{'status':'fail_or_not_aligned'}}
    trusted=assess_email('Hello','A normal meeting update',trusted_authentication=verified)
    assert trusted['signals']['trusted_authentication']==75
    assert any(x['category']=='trusted_authentication' for x in trusted['evidence'])

def test_external_url_reputation_fuses_positive_matches_only():
    from emailguardian.risk import assess_email
    clean=assess_email('Notice','A normal update',external_url_results=[{'url':'https://example.test','reputation':{'configured':True,'results':[{'provider':'google_webrisk','status':'no_match_returned'}]}}])
    assert clean['signals']['url_reputation'] is None
    bad=assess_email('Notice','A normal update',external_url_results=[{'url':'https://bad.test','reputation':{'configured':True,'results':[{'provider':'google_webrisk','status':'match','threat_types':['SOCIAL_ENGINEERING']}]}}])
    assert bad['signals']['url_reputation']==95
    assert any(x['category']=='url_reputation' for x in bad['evidence'])
