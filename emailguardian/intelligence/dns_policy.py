"""DNS policy lookups. These do NOT validate an individual message's SPF/DKIM/DMARC result."""
import re

def inspect_domain_policy(domain: str, timeout: float = 2.0) -> dict:
    domain=(domain or "").strip().lower().strip(".")
    if not domain or "." not in domain or len(domain)>253:
        return {"domain":domain,"status":"not_checked","findings":["invalid_or_missing_domain"]}
    try:
        import dns.resolver
    except ImportError:
        return {"domain":domain,"status":"unavailable","reason":"Install dnspython to enable DNS policy checks."}
    resolver=dns.resolver.Resolver(); resolver.lifetime=timeout; resolver.timeout=timeout
    out={"domain":domain,"status":"checked","records":{},"findings":[]}
    for key,name in (("spf",domain),("dmarc",f"_dmarc.{domain}")):
        try:
            txt=[b"".join(r.strings).decode("utf-8","replace") for r in resolver.resolve(name,"TXT")]
            matches=[x for x in txt if ("v=spf1" in x.lower() if key=="spf" else "v=dmarc1" in x.lower())]
            out["records"][key]=matches
            if not matches: out["findings"].append(f"{key}_record_not_found")
        except Exception as exc:
            out["records"][key]=[]; out["findings"].append(f"{key}_lookup_unavailable_or_missing")
    out["note"]="DNS policy presence only. SPF/DKIM/DMARC message authentication must be validated by a trusted receiving MTA; DKIM cryptographic verification needs the original signed message."
    return out
