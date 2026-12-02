"""Train leakage-aware, calibrated email-security ML baselines. Malicious label is 0."""
from pathlib import Path
import argparse,json,time,pickle
import pandas as pd
from sklearn.pipeline import Pipeline
from sklearn.compose import ColumnTransformer
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler
from sklearn.linear_model import LogisticRegression
from sklearn.svm import LinearSVC
from sklearn.naive_bayes import MultinomialNB
from sklearn.ensemble import RandomForestClassifier,ExtraTreesClassifier
from sklearn.tree import DecisionTreeClassifier
from sklearn.neighbors import KNeighborsClassifier
from sklearn.metrics import accuracy_score,precision_recall_fscore_support,classification_report,confusion_matrix,roc_auc_score,average_precision_score,brier_score_loss
from sklearn.model_selection import GridSearchCV,StratifiedKFold,StratifiedGroupKFold
from sklearn.calibration import CalibratedClassifierCV,calibration_curve
from emailguardian.datasets import load_email_dataset,prepare_dataset,split_dataset
from emailguardian.features import add_structured_features,MODEL_COLUMNS,NUMERIC_COLUMNS

def main():
 p=argparse.ArgumentParser();p.add_argument("--data",required=True);p.add_argument("--output",default="artifacts/email_ml");p.add_argument("--quick",action="store_true");p.add_argument("--near-duplicate-threshold",type=float,default=.97);a=p.parse_args()
 raw=load_email_dataset(a.data); df=add_structured_features(prepare_dataset(raw,a.near_duplicate_threshold)); tr,te,split=split_dataset(df)
 x=df[MODEL_COLUMNS];xtr=x.iloc[tr];xte=x.iloc[te];ytr=df.iloc[tr].target;yte=df.iloc[te].target
 group_values=df.iloc[tr].campaign_id.fillna("").astype(str).tolist()
 use_groups=split=="campaign_group_split" and len(set(g for g in group_values if g))>=3
 if use_groups:
  group_values=[g if g else f"train-row-{i}" for i,g in enumerate(group_values)]
  n_splits=min(3 if a.quick else 5,len(set(group_values)))
  if n_splits<3:raise ValueError("At least three training campaign groups are required for grouped cross-validation.")
  cv=StratifiedGroupKFold(n_splits=n_splits,shuffle=True,random_state=42)
  cv_splits=list(cv.split(xtr,ytr,group_values)); cv_kind=f"StratifiedGroupKFold_{n_splits}"
 else:
  cv=StratifiedKFold(n_splits=3 if a.quick else 5,shuffle=True,random_state=42)
  cv_splits=list(cv.split(xtr,ytr)); cv_kind="StratifiedKFold_with_temporal_holdout" if split=="time_based_split" else "StratifiedKFold_no_campaign_cv"
 models={
  "LogisticRegression":(LogisticRegression(max_iter=1500,class_weight="balanced"),{"clf__C":[1.0] if a.quick else [.5,1,2]}),
  "LinearSVC":(LinearSVC(class_weight="balanced",max_iter=50000),{"clf__C":[1.0] if a.quick else [.5,1,2]}),
  "MultinomialNB":(MultinomialNB(),{"clf__alpha":[.5,1.0]}),
  "DecisionTree":(DecisionTreeClassifier(class_weight="balanced",random_state=42),{"clf__max_depth":[None,40] if not a.quick else [None]}),
  "RandomForest":(RandomForestClassifier(n_estimators=120 if a.quick else 250,class_weight="balanced",random_state=42,n_jobs=1),{"clf__max_depth":[None,40] if not a.quick else [None]}),
  "ExtraTrees":(ExtraTreesClassifier(n_estimators=120 if a.quick else 250,class_weight="balanced",random_state=42,n_jobs=1),{"clf__max_depth":[None,40] if not a.quick else [None]}),
  "KNN":(KNeighborsClassifier(n_neighbors=5),{"clf__weights":["uniform","distance"] if not a.quick else ["distance"]})
 }
 try:
  from xgboost import XGBClassifier
  models["XGBoost"]=(XGBClassifier(n_estimators=150 if a.quick else 300,max_depth=5,learning_rate=.08,subsample=.9,colsample_bytree=.9,eval_metric="logloss",n_jobs=1,random_state=42),{"clf__max_depth":[4,6] if not a.quick else [5]})
 except ImportError: pass
 try:
  from lightgbm import LGBMClassifier
  models["LightGBM"]=(LGBMClassifier(n_estimators=150 if a.quick else 300,class_weight="balanced",n_jobs=1,verbosity=-1,random_state=42),{"clf__num_leaves":[31,63] if not a.quick else [31]})
 except ImportError: pass
 out=Path(a.output);out.mkdir(parents=True,exist_ok=True);rows=[]
 for name,(clf,grid) in models.items():
  features=ColumnTransformer([("body_tfidf",TfidfVectorizer(ngram_range=(1,2),min_df=2,max_features=150000,sublinear_tf=True),"text"),("subject_tfidf",TfidfVectorizer(ngram_range=(1,2),min_df=1,max_features=30000,sublinear_tf=True),"subject_feature"),("sender_domain_char",TfidfVectorizer(analyzer="char",ngram_range=(2,5),min_df=1,max_features=10000),"sender_domain"),("numeric",StandardScaler(with_mean=False),NUMERIC_COLUMNS)],remainder="drop",sparse_threshold=.3)
  pipe=Pipeline([("features",features),("clf",clf)])
  search=GridSearchCV(pipe,grid,cv=cv_splits,scoring="f1_macro",n_jobs=-1,refit=True);start=time.perf_counter();search.fit(xtr,ytr);search_seconds=time.perf_counter()-start
  # Calibrate each CV fold on held-out fold predictions; group-aware splits are reused where available.
  calibrated=CalibratedClassifierCV(estimator=search.best_estimator_,method="sigmoid",cv=cv_splits,ensemble=True)
  cal_start=time.perf_counter();calibrated.fit(xtr,ytr);cal_seconds=time.perf_counter()-cal_start
  inf_start=time.perf_counter();probs=calibrated.predict_proba(xte);latency=(time.perf_counter()-inf_start)/max(1,len(xte))*1000
  classes=list(calibrated.classes_); p_mal=probs[:,classes.index(0)];pred=(p_mal>=.5).astype(int);truth=(yte.to_numpy()==0).astype(int)
  pr,rc,f1,_=precision_recall_fscore_support(truth,pred,average="binary",zero_division=0)
  frac,mean=calibration_curve(truth,p_mal,n_bins=10,strategy="quantile") if len(set(p_mal))>2 else ([],[])
  row={"model":name,"test_split_strategy":split,"accuracy":float(accuracy_score(truth,pred)),"malicious_precision":float(pr),"malicious_recall":float(rc),"malicious_f1":float(f1),"pr_auc":float(average_precision_score(truth,p_mal)),"roc_auc":float(roc_auc_score(truth,p_mal)),"false_positive_rate":float(((pred==1)&(truth==0)).sum()/max(1,(truth==0).sum())),"brier_score":float(brier_score_loss(truth,p_mal)),"avg_inference_ms_per_email":float(latency),"search_seconds":search_seconds,"calibration_seconds":cal_seconds,"training_seconds":search_seconds+cal_seconds,"cv_f1_macro":float(search.best_score_),"confusion_matrix":confusion_matrix(truth,pred).tolist(),"report":classification_report(truth,pred,output_dict=True,zero_division=0),"calibration_curve":{"mean_predicted_probability":[float(x) for x in mean],"fraction_positive":[float(x) for x in frac]},"best_params":search.best_params_}
  rows.append(row);model_file=out/f"{name.lower()}.pkl";pickle.dump(calibrated,open(model_file,"wb"));row["model_size_mb"]=round(model_file.stat().st_size/1024/1024,3)
  print(name,"malicious_f1=",round(row["malicious_f1"],4),"PR-AUC=",round(row["pr_auc"],4))
 rows.sort(key=lambda r:r["cv_f1_macro"],reverse=True);best=rows[0];pickle.dump(pickle.load(open(out/f"{best['model'].lower()}.pkl","rb")),open(out/"best_model.pkl","wb"))
 metadata={"task":"email threat triage binary baseline","malicious_label":0,"legitimate_label":1,"split_strategy":split,"cross_validation":cv_kind,"rows_after_deduplication":len(df),"feature_columns":MODEL_COLUMNS,"structured_numeric_features":NUMERIC_COLUMNS,"deduplication":df.attrs,"train_rows":len(tr),"test_rows":len(te),"source":str(a.data),"threshold":.5,"threshold_note":"Fixed 0.5 on calibrated probabilities; choose an operating threshold on a separate validation set for production.","results":rows,"best_model":best["model"],"limitations":"Metrics describe only the supplied corpus. Do not claim real-world performance without independent temporal/campaign-separated validation."}
 (out/"metrics.json").write_text(json.dumps(metadata,indent=2));print(json.dumps({"best_model_selected_by_cv":best["model"],"cv_f1_macro":best["cv_f1_macro"],"held_out_malicious_f1":best["malicious_f1"],"split":split,"cv":cv_kind},indent=2))
if __name__=="__main__":main()
