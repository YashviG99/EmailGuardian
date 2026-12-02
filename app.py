"""Streamlit fallback UI for local demo. The primary frontend is in frontend/."""
import streamlit as st
from emailguardian.risk import assess_email
from emailguardian.ml import LegacyMLPredictor
from emailguardian.ai_analyst import explain_findings

st.set_page_config(page_title="EmailGuardian AI", page_icon="✉️", layout="wide")
st.title("✉️ EmailGuardian AI")
st.caption("Beyond Spam Detection — Intelligent Email Threat Investigation")
predictor = LegacyMLPredictor()
with st.sidebar:
    st.subheader("Engine status")
    st.write("Legacy ML:", "Available" if predictor.available else "Not loaded")
    if not predictor.available: st.caption(predictor.load_error)
    st.warning("Heuristic triage is not proof that an email is safe or malicious.")
subject=st.text_input("Email subject")
sender=st.text_input("Sender address")
reply=st.text_input("Reply-To (optional)")
body=st.text_area("Email body",height=240)
if st.button("Investigate email",type="primary",disabled=not body.strip()):
    ml=predictor.predict(f"{subject}\n{body}")
    result=assess_email(subject,body,sender,reply or None,model_outputs={"ml":ml})
    st.metric("GuardianRisk-X triage score",f"{result['risk_score']}/100",result["risk_level"])
    st.subheader(result["classification"])
    st.info(explain_findings(result)["summary"])
    st.subheader("Evidence")
    if result["evidence"]: st.dataframe(result["evidence"],use_container_width=True)
    else: st.success("No strong heuristic indicators found. This does not certify the email as safe.")
    st.subheader("Recommendations")
    for item in result["recommendations"]: st.write("•",item)
    st.caption(result["disclaimer"])
