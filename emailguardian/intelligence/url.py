from urllib.parse import urlparse
import ipaddress, re, difflib
from emailguardian.text import extract_urls

SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd"}
SUSPICIOUS_TLDS = {".zip", ".mov", ".click", ".top", ".work", ".country"}

def analyze_url(raw: str) -> dict:
    value = raw.strip()
    candidate = value if "://" in value else "http://" + value
    parsed = urlparse(candidate)
    host = (parsed.hostname or "").lower().rstrip(".")
    findings, score = [], 0
    if not host:
        return {"url": raw, "score": 25, "findings": ["URL could not be parsed"], "status": "unknown"}
    try:
        ipaddress.ip_address(host)
        findings.append("URL uses a literal IP address"); score += 25
    except ValueError:
        pass
    if "@" in parsed.netloc:
        findings.append("URL contains user-info syntax that can disguise its destination"); score += 25
    if len(value) > 100:
        findings.append("Unusually long URL"); score += 10
    if host in SHORTENERS:
        findings.append("URL shortener hides the final destination"); score += 15
    if host.startswith("xn--") or ".xn--" in host or any(ord(ch)>127 for ch in host):
        findings.append("Internationalized/punycode domain requires careful verification"); score += 15
    known_brands={"paypal.com","microsoft.com","google.com","apple.com","amazon.com","facebook.com","instagram.com","linkedin.com","icicibank.com","hdfcbank.com","sbi.co.in"}
    for brand in known_brands:
        if host!=brand and not host.endswith("."+brand):
            ratio=difflib.SequenceMatcher(None,host,brand).ratio()
            if ratio>=.82 and host.count(".")<=3:
                findings.append(f"Domain resembles a known brand domain ({brand}); verify independently"); score+=25; break
    if any(host.endswith(tld) for tld in SUSPICIOUS_TLDS):
        findings.append("Domain uses a TLD frequently seen in abuse; not proof of maliciousness"); score += 10
    if host.count(".") >= 4:
        findings.append("Unusually deep subdomain structure"); score += 10
    if parsed.scheme != "https":
        findings.append("URL does not use HTTPS"); score += 5
    score = min(score, 100)
    return {"url": raw, "host": host, "score": score, "findings": findings, "status": "heuristic_only"}

def analyze_urls(text: str, extra_urls: list[str] | None = None) -> list[dict]:
    from emailguardian.text import extract_urls
    urls = list(dict.fromkeys((extra_urls or []) + extract_urls(text)))
    return [analyze_url(u) for u in urls]
