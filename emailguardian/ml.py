from pathlib import Path
import pickle
import pandas as pd
from emailguardian.text import clean_email_text
from emailguardian.features import add_structured_features,MODEL_COLUMNS

class LegacyMLPredictor:
    """Loads only an email-trained structured-feature pipeline by default."""
    def __init__(self,model_path=None,vectorizer_path=None,label_mode=None):
        self.pipeline=self.model=self.vectorizer=None;self.load_error=None;self.label_mode=label_mode or "email_malicious_0"
        if model_path:candidates=[Path(model_path)]
        else:
            candidates=[];registry=Path("artifacts/registry/registry.json")
            if registry.exists():
                try:
                    data=__import__('json').loads(registry.read_text());active=data.get("active",{}).get("email-threat-ml")
                    row=next(x for x in data.get("models",{}).get("email-threat-ml",[]) if x.get("version")==active)
                    candidates.append(Path(row["artifact"]))
                except Exception:pass
            candidates.append(Path("artifacts/email_ml/best_model.pkl"))
        modern=next((p for p in candidates if p and p.exists()),None)
        if modern:
            try:
                candidate=pickle.load(open(modern,"rb"))
                inner=candidate
                if hasattr(candidate,"calibrated_classifiers_") and candidate.calibrated_classifiers_:
                    inner=getattr(candidate.calibrated_classifiers_[0],"estimator",candidate)
                if hasattr(inner,"named_steps") and "features" in inner.named_steps:self.pipeline=candidate;return
                self.load_error="Artifact is not a structured email-training pipeline."
            except Exception as exc:self.load_error=f"Could not load trained email pipeline: {type(exc).__name__}"
        # Legacy SMS artifacts are supported only when explicitly requested with both paths.
        if model_path and vectorizer_path:
            try:
                self.model=pickle.load(open(Path(model_path),"rb"));self.vectorizer=pickle.load(open(Path(vectorizer_path),"rb"));self.label_mode=label_mode or "legacy_sms"
            except Exception as exc:self.load_error=f"Could not load explicit legacy artifacts: {type(exc).__name__}"
        else:self.load_error="No email-trained model found. Train one with emailguardian.train_email_models before claiming email classification."
    @property
    def available(self):return self.pipeline is not None or (self.model is not None and self.vectorizer is not None)
    def _features(self,subject="",body="",sender="",reply_to="",urls=None,headers=None,attachments=None):
        row={"subject":subject or "","body":body or "","sender":sender or "","reply_to":reply_to or "","urls":urls or [],"headers":headers or {},"attachment_count":len(attachments or [])}
        row["text"]=clean_email_text(f"{row['subject']} {row['body']}")
        return add_structured_features(pd.DataFrame([row]))[MODEL_COLUMNS]
    def predict_email(self,subject="",body="",sender="",reply_to="",urls=None,headers=None,attachments=None)->dict:
        if not self.available:return {"available":False,"error":self.load_error}
        if self.pipeline is not None:
            features=self._features(subject,body,sender,reply_to,urls,headers,attachments);raw=self.pipeline.predict(features)[0];model=self.pipeline;model_input=features
        else:
            cleaned=clean_email_text(f"{subject} {body}");model_input=self.vectorizer.transform([cleaned]);raw=self.model.predict(model_input)[0];model=self.model
        malicious=int(raw)==0
        label=("Malicious" if malicious else "Legitimate") if self.label_mode=="email_malicious_0" else ("Spam" if malicious else "Ham")
        confidence=None;malicious_score=None
        try:
            probs=model.predict_proba(model_input)[0];classes=list(model.classes_);malicious_score=float(probs[classes.index(0)]);confidence=float(max(probs))
        except Exception:
            try:malicious_score=float(1/(1+__import__('math').exp(float(model.decision_function(model_input)[0]))))
            except Exception:pass
        return {"available":True,"prediction":label,"confidence":confidence,"malicious_score":malicious_score,"risk_score":round((malicious_score if malicious_score is not None else (.7 if malicious else .1))*100),"raw_prediction":int(raw),"label_mode":self.label_mode}
    def predict(self,text: str)->dict:return self.predict_email(body=text)
    def explain_email(self,subject="",body="",sender="",reply_to="",urls=None,headers=None,attachments=None)->dict:
        if self.pipeline is not None:
            from emailguardian.xai import explain_linear_pipeline
            model=self.pipeline
            if hasattr(model,"calibrated_classifiers_") and model.calibrated_classifiers_:
                model=getattr(model.calibrated_classifiers_[0],"estimator",model)
            return explain_linear_pipeline(model,self._features(subject,body,sender,reply_to,urls,headers,attachments))
        return {"available":False,"method":"no_email_pipeline_available"}
    def explain(self,text: str)->dict:return self.explain_email(body=text)
