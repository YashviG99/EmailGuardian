import os
def explain_findings(analysis: dict) -> dict:
    """Safe deterministic fallback. Optional LLM integration is deliberately not enabled by default."""
    evidence = analysis.get("evidence", [])
    if evidence:
        summary = "The message contains indicators that warrant review. The findings below are heuristic signals, not proof."
        bullets = [f"{x['category']}: {x['indicator']} — {x['detail']}" for x in evidence]
    else:
        summary = "No strong indicators were found by the configured checks. Missing evidence means the message cannot be certified safe."
        bullets = []
    return {"summary": summary, "evidence_summary": bullets,
            "recommended_actions": analysis.get("recommendations", []),
            "llm_enabled": False,
            "note": "Connect a reviewed LLM provider to enable generative explanations. Email content must remain untrusted input."}
