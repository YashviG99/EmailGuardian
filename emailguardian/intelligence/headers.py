"""Header-derived indicators. Supplied headers are untrusted unless verified by trusted MTA."""
import re
from email.utils import parseaddr

def _domain(value: str)->str:
    _,address=parseaddr(value or "")
    return address.rsplit("@",1)[-1].strip().lower() if "@" in address else ""

def analyze_headers(headers: dict[str,str]|None)->dict:
    h={str(k).lower():str(v) for k,v in (headers or {}).items()};findings=[];score=0
    auth=h.get("authentication-results","").lower()
    trusted_auth=False
    if auth:
        for mechanism in ("spf","dkim","dmarc"):
            if re.search(rf"\b{mechanism}\s*=\s*(fail|softfail|temperror|permerror)\b",auth):
                findings.append({"indicator":f"{mechanism}_reported_failure","severity":"low","matched_text":f"{mechanism.upper()} failure reported in user-supplied Authentication-Results; not independently verified"})
            elif re.search(rf"\b{mechanism}\s*=\s*pass\b",auth):
                findings.append({"indicator":f"{mechanism}_reported_pass","severity":"low","matched_text":f"{mechanism.upper()} pass claimed by supplied header; not independently verified"})
    else:findings.append({"indicator":"authentication_results_missing","severity":"low","matched_text":"No Authentication-Results header supplied; message authentication cannot be verified."})
    from_domain=_domain(h.get("from",""));reply_domain=_domain(h.get("reply-to",""));return_domain=_domain(h.get("return-path",""));message_id=h.get("message-id","")
    if from_domain and reply_domain and from_domain!=reply_domain:
        findings.append({"indicator":"reply_to_domain_mismatch","severity":"high","matched_text":"Reply-To domain differs from From domain"});score+=20
    if from_domain and return_domain and from_domain!=return_domain:
        findings.append({"indicator":"return_path_domain_mismatch","severity":"medium","matched_text":"Return-Path domain differs from From domain; forwarding services can also cause this"});score+=10
    mid_domain=message_id.rsplit("@",1)[-1].strip(" >") if "@" in message_id else ""
    if from_domain and mid_domain and mid_domain.lower()!=from_domain:
        findings.append({"indicator":"message_id_domain_mismatch","severity":"low","matched_text":"Message-ID domain differs from From domain; not proof of spoofing"})
    received=h.get("received","")
    received_count=len(re.findall(r"\bfrom\b",received,re.I))
    if not received:findings.append({"indicator":"received_chain_missing","severity":"low","matched_text":"No Received chain supplied; routing provenance is unavailable."})
    elif received_count>20:
        findings.append({"indicator":"unusually_long_received_chain","severity":"low","matched_text":f"{received_count} Received 'from' segments supplied; routing chain is untrusted until validated by the receiving MTA"})
    received_spf=h.get("received-spf","").lower()
    if received_spf and any(x in received_spf for x in ("fail","softfail","permerror")):
        findings.append({"indicator":"received_spf_failure_reported","severity":"low","matched_text":"Received-SPF reports failure in supplied header; it is untrusted until validated by the receiving MTA"})
    dkim_sig=h.get("dkim-signature","")
    dkim_domain=re.search(r"(?:^|;)\s*d=([^;\s]+)",dkim_sig,re.I)
    if dkim_domain:findings.append({"indicator":"dkim_signature_present","severity":"low","matched_text":f"DKIM signature claims d={dkim_domain.group(1)}; cryptographic verification is separate"})
    available=bool(auth or received or received_spf or dkim_sig or return_domain or message_id)
    return {"available":available,"score":min(score,100),"findings":findings,"authentication_results_present":bool(auth),"authentication_results_trusted":trusted_auth,"received_hops_estimate":received_count,"from_domain":from_domain,"reply_to_domain":reply_domain,"return_path_domain":return_domain,"status":"unverified_user_supplied_headers","note":"Supplied Authentication-Results and Received-SPF headers are not trusted evidence. Use the server-to-server trusted-MTA verification path for SPF/DKIM/DMARC."}
