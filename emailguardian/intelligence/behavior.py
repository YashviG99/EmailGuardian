"""Exploratory anomaly scoring over numeric sender activity aggregates, not mailbox surveillance."""
def fit_and_score(rows: list[dict]) -> dict:
    if len(rows)<10:return {"available":False,"reason":"At least 10 reviewed activity aggregates are required."}
    try:
        import numpy as np
        from sklearn.ensemble import IsolationForest
        keys=("messages_per_day","unique_recipients","after_hours_ratio","external_ratio","new_domain_ratio")
        features=np.asarray([[float(r.get(k,0) or 0) for k in keys] for r in rows],dtype=float)
        if not np.isfinite(features).all():return {"available":False,"reason":"Activity features must contain only finite numeric values."}
        if np.abs(features).max()>1e9:return {"available":False,"reason":"Activity feature magnitude exceeds the safe limit."}
        model=IsolationForest(contamination="auto",random_state=42,n_estimators=150).fit(features)
        scores=model.decision_function(features);preds=model.predict(features)
        return {"available":True,"results":[{"index":i,"anomaly":bool(preds[i]==-1),"anomaly_score":float(-scores[i])} for i in range(len(rows))],"features":list(keys),"note":"Exploratory unsupervised anomaly scores; fit a context-specific baseline on consented data before operational use."}
    except ImportError:return {"available":False,"reason":"Install scikit-learn."}
    except (TypeError,ValueError) as exc:return {"available":False,"reason":f"Invalid activity features: {type(exc).__name__}"}
