"""Faithful local explanations for supported structured vector-space models."""
from __future__ import annotations

def explain_linear_pipeline(pipeline, features, top_k: int=10) -> dict:
    try:
        transformer=pipeline.named_steps.get("features") or pipeline.named_steps.get("tfidf");clf=pipeline.named_steps.get("clf")
        if transformer is None or clf is None:return {"available":False,"method":"unsupported_pipeline"}
        x=transformer.transform(features)
        names=transformer.get_feature_names_out()
        classes=list(getattr(clf,"classes_",[]))
        if hasattr(clf,"coef_"):
            coef=clf.coef_[0];direction=-coef if classes and classes[-1]==1 else coef
            contributions=(x.multiply(direction).toarray()[0] if hasattr(x,"multiply") else (x*direction).ravel());method="linear_model_feature_contribution"
            ids=contributions.argsort()[::-1];items=[{"feature":str(names[i]),"contribution":float(contributions[i])} for i in ids if contributions[i]>0][:top_k]
            return {"available":True,"method":method,"target":"malicious_class_0","top_features":items,"caveat":"Local feature contribution for this fitted pipeline, not a causal explanation."}
        if hasattr(clf,"feature_log_prob_"):
            direction=clf.feature_log_prob_[0]-clf.feature_log_prob_[1]
            contributions=(x.multiply(direction).toarray()[0] if hasattr(x,"multiply") else (x*direction).ravel());method="naive_bayes_log_likelihood_contribution"
            ids=contributions.argsort()[::-1];items=[{"feature":str(names[i]),"contribution":float(contributions[i])} for i in ids if contributions[i]>0][:top_k]
            return {"available":True,"method":method,"target":"malicious_class_0","top_features":items,"caveat":"Local log-likelihood contribution, not a causal explanation."}
        if hasattr(clf,"feature_importances_"):
            importance=clf.feature_importances_;ids=importance.argsort()[::-1][:top_k]
            return {"available":True,"method":"global_tree_feature_importance","top_features":[{"feature":str(names[i]),"importance":float(importance[i])} for i in ids if importance[i]>0],"caveat":"Global model importance, not a per-email explanation."}
        return {"available":False,"method":"model_has_no_supported_feature_attribution"}
    except Exception as exc:return {"available":False,"method":"error","reason":type(exc).__name__}

def explain_with_shap(pipeline,text: str,feature_builder,max_evals: int=120) -> dict:
    try:
        import shap
        masker=shap.maskers.Text(r"\W+")
        def predict_texts(texts):return pipeline.predict_proba(__import__('pandas').DataFrame([feature_builder(str(t)) for t in texts]))[:,0]
        explainer=shap.Explainer(predict_texts,masker);values=explainer([text],max_evals=max_evals)
        tokens=list(values.data[0]);scores=list(values.values[0]);items=sorted([{"token":str(t),"contribution":float(v)} for t,v in zip(tokens,scores)],key=lambda x:abs(x["contribution"]),reverse=True)[:12]
        return {"available":True,"method":"shap_text","attributions":items}
    except ImportError:return {"available":False,"method":"shap_not_installed"}
    except Exception as exc:return {"available":False,"method":"shap_error","reason":type(exc).__name__}

def explain_with_lime(pipeline,text: str,feature_builder) -> dict:
    try:
        from lime.lime_text import LimeTextExplainer
        import pandas as pd
        explainer=LimeTextExplainer(class_names=["malicious","legitimate"])
        def predict_texts(texts):return pipeline.predict_proba(pd.DataFrame([feature_builder(str(t)) for t in texts]))
        exp=explainer.explain_instance(text,predict_texts,num_features=10)
        return {"available":True,"method":"lime_text","attributions":[{"token":w,"contribution":float(v)} for w,v in exp.as_list()]}
    except ImportError:return {"available":False,"method":"lime_not_installed"}
    except Exception as exc:return {"available":False,"method":"lime_error","reason":type(exc).__name__}
