"""Human-reviewed active-learning candidate selection; never retrains or promotes automatically."""
def select_candidates(scans,limit=50):
    candidates=[]
    for scan in scans:
        result=scan.result_json or {}; outputs=result.get("model_outputs",{}); ml=outputs.get("ml",{}) if isinstance(outputs,dict) else {}
        score=ml.get("malicious_score") if isinstance(ml,dict) else None
        confidence=ml.get("confidence") if isinstance(ml,dict) else None
        if score is None or .35<=float(score)<=.65 or (confidence is not None and float(confidence)<.65):
            candidates.append({"scan_id":scan.id,"subject":scan.subject,"malicious_score":score,"confidence":confidence,"risk_score":result.get("risk_score"),"reason":"uncertain_or_missing_model_score"})
        if len(candidates)>=limit:break
    return {"candidates":candidates,"count":len(candidates),"note":"Candidate queue only. A reviewer must verify labels and source rights before adding examples to training data."}
