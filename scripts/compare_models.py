"""Create a unified ML/DL comparison report from saved model metric JSON files."""
import json,csv
from pathlib import Path

def main():
 candidates=[Path("artifacts/email_ml/metrics.json"),Path("artifacts/dl/lstm_metrics.json"),Path("artifacts/dl/bilstm_metrics.json"),Path("artifacts/dl/distilbert/metrics.json")]
 rows=[];sources=[]
 for path in candidates:
  if not path.exists():continue
  data=json.loads(path.read_text());sources.append(str(path))
  if path.name=="metrics.json" and "results" in data:
   for r in data["results"]:rows.append({"model":r.get("model"),"malicious_precision":r.get("malicious_precision"),"malicious_recall":r.get("malicious_recall"),"malicious_f1":r.get("malicious_f1"),"pr_auc":r.get("pr_auc"),"roc_auc":r.get("roc_auc"),"false_positive_rate":r.get("false_positive_rate"),"brier_score":r.get("brier_score"),"avg_inference_ms_per_email":r.get("avg_inference_ms_per_email"),"model_size_mb":r.get("model_size_mb"),"test_split_strategy":data.get("split_strategy")})
  elif "model" in data:
   m=data.get("metrics",data)
   rows.append({"model":data.get("model"),"malicious_precision":m.get("test_malicious_precision",m.get("malicious_precision")),"malicious_recall":m.get("test_malicious_recall",m.get("malicious_recall")),"malicious_f1":m.get("test_malicious_f1",m.get("malicious_f1")),"pr_auc":m.get("test_pr_auc",m.get("pr_auc")),"roc_auc":m.get("test_roc_auc",m.get("roc_auc")),"false_positive_rate":m.get("test_false_positive_rate",m.get("false_positive_rate")),"brier_score":m.get("test_brier_score",m.get("brier_score")),"avg_inference_ms_per_email":data.get("avg_inference_ms_per_email"),"model_size_mb":data.get("model_size_mb"),"test_split_strategy":data.get("test_split_strategy")})
 if not rows:
  print(json.dumps({"available":False,"note":"Train at least one email ML/DL model before comparing metrics."},indent=2));return
 out=Path("artifacts/comparison");out.mkdir(parents=True,exist_ok=True)
 rows.sort(key=lambda x:(x.get("malicious_f1") is not None,x.get("malicious_f1") or 0),reverse=True)
 splits=sorted({str(x.get("test_split_strategy")) for x in rows if x.get("test_split_strategy")})
 report={"available":True,"models":rows,"results":rows,"split_strategy":splits[0] if len(splits)==1 else ("mixed: "+", ".join(splits) if splits else "unknown"),"source_metric_files":sources,"note":"Compare only if each model used the same underlying corpus, label mapping and held-out split. DL and ML metrics may not be directly comparable otherwise."}
 (out/"model_comparison.json").write_text(json.dumps(report,indent=2))
 if rows:
  with open(out/"model_comparison.csv","w",newline="",encoding="utf-8") as f:
   w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)
 print(json.dumps(report,indent=2))
if __name__=="__main__":main()
