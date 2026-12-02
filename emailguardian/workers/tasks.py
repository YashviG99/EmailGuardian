from emailguardian.workers.celery_app import app
@app.task(bind=True,autoretry_for=(Exception,),retry_backoff=True,retry_kwargs={"max_retries":3})
def analyze_email_batch(self,records: list[dict]):
    from emailguardian.risk import assess_email
    from emailguardian.ml import LegacyMLPredictor
    from emailguardian.ai_analyst import explain_findings
    predictor=LegacyMLPredictor(); results=[]
    try:
        from emailguardian.dl.inference import DeepLearningPredictor
        dl_predictor=DeepLearningPredictor()
    except Exception:dl_predictor=None
    total=len(records)
    for index,row in enumerate(records,1):
        subject=str(row.get("subject","")); body=str(row.get("body","")); text=f"{subject}\n{body}"
        ml=predictor.predict_email(subject,body,row.get("sender"),row.get("reply_to"),row.get("urls"),row.get("headers")); dl=dl_predictor.predict(text) if dl_predictor else {"available":False,"predictions":{}}
        result=assess_email(subject,body,row.get("sender"),row.get("reply_to"),row.get("urls"),row.get("headers"),{"ml":ml,"dl":dl})
        result["xai"]=predictor.explain_email(subject,body,row.get("sender"),row.get("reply_to"),row.get("urls"),row.get("headers")) if predictor.available else {"available":False,"method":"no_model"}
        result["ai_explanation"]=explain_findings(result); results.append({"index":index,"subject":subject[:200],"result":result})
        self.update_state(state="PROGRESS",meta={"completed":index,"total":total,"percent":round(index/total*100)})
    return {"total":len(results),"results":results,"note":"Batch results use the same configured model and heuristic stack as single-email analysis. Raw email bodies are not included in the returned report."}
