"""Message authentication checks. SPF requires trusted SMTP transport context."""
from __future__ import annotations
import re
from email import policy
from email.parser import BytesParser

def _domain(address: str) -> str:
    value=address.rsplit("@",1)[-1].strip().strip("> ").lower()
    return value if "." in value else ""

def _aligned(a: str,b: str,strict: bool=False) -> bool:
    a=(a or "").lower().strip("."); b=(b or "").lower().strip(".")
    if not a or not b:return False
    if strict:return a==b
    try:
        from publicsuffix2 import get_sld
        return get_sld(a)==get_sld(b)
    except Exception:return a==b or a.endswith("."+b) or b.endswith("."+a)

def verify_message_authentication(raw_email: bytes, smtp_context: dict|None=None) -> dict:
    msg=BytesParser(policy=policy.default).parsebytes(raw_email)
    from_addr=msg.get("From",""); from_domain=_domain(str(from_addr)); dkim_header=str(msg.get("DKIM-Signature",""))
    dkim_domain=(re.search(r"(?:^|;)\s*d=([^;\s]+)",dkim_header,re.I).group(1).lower() if re.search(r"(?:^|;)\s*d=([^;\s]+)",dkim_header,re.I) else "")
    dkim={"status":"not_checked","reason":"dkimpy is not installed or no signature was present"}
    if dkim_header:
        try:
            import dkim
            ok=bool(dkim.verify(raw_email)); dkim={"status":"pass" if ok else "fail","signing_domain":dkim_domain}
        except ImportError:dkim={"status":"unavailable","reason":"Install requirements-security.txt to enable DKIM cryptographic verification."}
        except Exception as exc:dkim={"status":"error","reason":type(exc).__name__,"signing_domain":dkim_domain}
    spf={"status":"not_verifiable","reason":"SPF requires the original SMTP connecting IP, MAIL FROM and HELO from a trusted receiving MTA."}
    ctx=smtp_context or {}
    if all(ctx.get(k) for k in ("client_ip","mail_from","helo")):
        try:
            import spf
            result,explanation=spf.check2(i=str(ctx["client_ip"]),s=str(ctx["mail_from"]),h=str(ctx["helo"]))
            spf={"status":str(result).lower(),"explanation":str(explanation)[:500],"mail_from_domain":_domain(str(ctx["mail_from"]))}
        except ImportError:spf={"status":"unavailable","reason":"Install requirements-security.txt to enable SPF evaluation."}
        except Exception as exc:spf={"status":"error","reason":type(exc).__name__}
    dmarc={"status":"not_checked","policy":None,"from_domain":from_domain}
    if from_domain:
        try:
            import dns.resolver
            records=[b"".join(r.strings).decode("utf-8","replace") for r in dns.resolver.resolve(f"_dmarc.{from_domain}","TXT",lifetime=3)]
            record=next((x for x in records if x.lower().startswith("v=dmarc1")),None)
            if record:
                policy_match=re.search(r"(?:^|;)\s*p=([^;]+)",record,re.I); policy_value=policy_match.group(1).lower() if policy_match else "none"
                adkim_match=re.search(r"(?:^|;)\s*adkim=([^;]+)",record,re.I); aspf_match=re.search(r"(?:^|;)\s*aspf=([^;]+)",record,re.I)
                adkim_strict=bool(adkim_match and adkim_match.group(1).lower()=="s"); aspf_strict=bool(aspf_match and aspf_match.group(1).lower()=="s")
                spf_domain=spf.get("mail_from_domain",""); spf_aligned=spf.get("status")=="pass" and _aligned(from_domain,spf_domain,aspf_strict)
                dkim_aligned=dkim.get("status")=="pass" and _aligned(from_domain,dkim_domain,adkim_strict)
                dmarc={"status":"pass" if spf_aligned or dkim_aligned else "fail_or_not_aligned","policy":policy_value,"from_domain":from_domain,"spf_aligned":spf_aligned,"dkim_aligned":dkim_aligned,"aspf":"strict" if aspf_strict else "relaxed","adkim":"strict" if adkim_strict else "relaxed"}
            else:dmarc={"status":"record_not_found","from_domain":from_domain}
        except ImportError:dmarc={"status":"unavailable","reason":"Install dnspython."}
        except Exception as exc:dmarc={"status":"lookup_error","reason":type(exc).__name__}
    return {"from_domain":from_domain,"spf":spf,"dkim":dkim,"dmarc":dmarc,"trusted_transport_context_supplied":bool(ctx),"warning":"Only pass SMTP connection metadata obtained directly from a trusted receiving MTA. User-uploaded Received headers and user-supplied IP values are not trusted evidence."}
