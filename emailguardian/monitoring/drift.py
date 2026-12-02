"""Population Stability Index for numeric operational indicators; not a model-quality guarantee."""
import numpy as np

def psi(reference,current,bins=10):
 ref=np.asarray(reference,dtype=float); cur=np.asarray(current,dtype=float)
 ref=ref[np.isfinite(ref)]; cur=cur[np.isfinite(cur)]
 if len(ref)<20 or len(cur)<20:raise ValueError("At least 20 observations are required in both reference and current samples.")
 edges=np.unique(np.quantile(ref,np.linspace(0,1,bins+1)))
 if len(edges)<3: return 0.0
 edges[0]=-np.inf; edges[-1]=np.inf
 a=np.histogram(ref,bins=edges)[0]/len(ref); b=np.histogram(cur,bins=edges)[0]/len(cur); a=np.clip(a,1e-6,None); b=np.clip(b,1e-6,None)
 return float(np.sum((b-a)*np.log(b/a)))

def drift_report(reference: dict,current: dict)->dict:
 out={}
 for key in reference.keys()&current.keys():
  try:
   value=psi(reference[key],current[key]); out[key]={"psi":value,"status":"high_drift" if value>=.25 else "moderate_drift" if value>=.1 else "low_drift"}
  except Exception as exc:out[key]={"status":"not_enough_data","reason":str(exc)}
 return {"features":out,"thresholds":{"moderate":.1,"high":.25},"note":"PSI is a monitoring heuristic. Investigate data quality and performance before retraining or promoting a model."}
