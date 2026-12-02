import re
PATTERNS = {
 "urgency": (r"\b(urgent|immediately|within \d+ hours?|account will be (?:blocked|suspended)|act now)\b", 20),
 "credential_request": (r"\b(password|login credentials|verify your account|confirm your password|one.time password|otp)\b", 35),
 "financial_request": (r"\b(wire transfer|bank account|payment details|gift cards|change of bank|new account number)\b", 35),
 "threat_or_reward": (r"\b(lottery|you have won|prize money|legal action|arrest warrant)\b", 10),
}
def analyze_content(text: str) -> dict:
    findings, score = [], 0
    low = (text or "").lower()
    for label, (pattern, weight) in PATTERNS.items():
        matches = re.findall(pattern, low, flags=re.I)
        if matches:
            findings.append({"indicator": label, "matches": len(matches), "severity": "high" if weight >= 20 else "medium"})
            score += weight
    return {"score": min(score, 100), "findings": findings}
