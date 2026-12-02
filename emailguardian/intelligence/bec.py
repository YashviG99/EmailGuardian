"""Transparent business-email-compromise language indicators; not a trained BEC classifier."""
import re
PATTERNS = {
 "payment_change": r"\b(change|update|new)\b.{0,35}\b(bank|account|wire|payment|beneficiary|iban)\b",
 "urgent_transfer": r"\b(wire|transfer|remit|payment)\b.{0,50}\b(urgent|today|immediately|confidential)\b",
 "gift_card_request": r"\b(gift cards?|itunes cards?|prepaid cards?)\b",
 "payroll_change": r"\b(payroll|salary)\b.{0,50}\b(change|update|redirect|account)\b",
 "executive_impersonation_language": r"\b(are you available|keep this confidential|between us|from the ceo|from the director)\b",
}
def analyze_bec(text: str) -> dict:
    found=[{"indicator":k,"matched_text":m.group(0)[:120],"severity":"high" if k in {"payment_change","urgent_transfer","payroll_change"} else "medium"} for k,p in PATTERNS.items() if (m:=re.search(p,text,re.I|re.S))]
    return {"possible_bec":bool(found),"findings":found,"note":"Language indicators only; verify requests through a separate trusted channel."}
