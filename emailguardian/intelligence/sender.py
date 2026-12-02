from email.utils import parseaddr
import difflib, re

def analyze_sender(sender: str | None, reply_to: str | None = None, trusted_domains: list[str] | None = None) -> dict:
    sender_name, sender_addr = parseaddr(sender or "")
    reply_name, reply_addr = parseaddr(reply_to or "")
    domain = sender_addr.rsplit("@", 1)[-1].lower() if "@" in sender_addr else ""
    reply_domain = reply_addr.rsplit("@", 1)[-1].lower() if "@" in reply_addr else ""
    findings, score = [], 0
    if trusted_domains is None:
        import os
        trusted_domains=[x.strip().lower() for x in os.getenv("TRUSTED_DOMAINS","").split(",") if x.strip()]
    if sender and not sender_addr:
        findings.append("Sender address could not be parsed"); score += 10
    if sender_addr and reply_addr and sender_addr.lower() != reply_addr.lower():
        findings.append("Reply-To differs from From address"); score += 25
    brand_domains={"microsoft":"microsoft.com","google":"google.com","paypal":"paypal.com","apple":"apple.com","amazon":"amazon.com","facebook":"facebook.com","instagram":"instagram.com","linkedin":"linkedin.com","icici":"icicibank.com","hdfc":"hdfcbank.com","sbi":"sbi.co.in"}
    display=sender_name.lower()
    for brand,expected in brand_domains.items():
        if brand in display and domain and domain!=expected and not domain.endswith("."+expected):
            findings.append(f"Display name references {brand} but sender domain is {domain}");score+=25;break
    if domain and trusted_domains:
        for trusted in trusted_domains:
            ratio = difflib.SequenceMatcher(None, domain, trusted.lower()).ratio()
            if domain != trusted.lower() and ratio >= 0.78:
                findings.append(f"Sender domain resembles configured trusted domain: {trusted}")
                score += 30
    if domain and (domain.startswith("xn--") or ".xn--" in domain):
        findings.append("Sender domain uses punycode"); score += 15
    return {"display_name": sender_name, "address": sender_addr, "domain": domain,
            "reply_to": reply_addr, "score": min(score, 100), "findings": findings,
            "status": "heuristic_only"}
