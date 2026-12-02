"""Train reproducible TF-IDF ML baselines on Category/Message CSV."""
from pathlib import Path
import argparse, json, pickle, time
import pandas as pd
from sklearn.model_selection import train_test_split, GridSearchCV, StratifiedKFold
from sklearn.pipeline import Pipeline
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import accuracy_score, precision_recall_fscore_support, classification_report, confusion_matrix, roc_auc_score, average_precision_score
from sklearn.linear_model import LogisticRegression
from sklearn.naive_bayes import MultinomialNB
from sklearn.svm import LinearSVC
from sklearn.ensemble import RandomForestClassifier, ExtraTreesClassifier

def main():
    p=argparse.ArgumentParser()
    p.add_argument("--data",default="data/dataset/dataset.csv")
    p.add_argument("--output",default="artifacts/ml")
    p.add_argument("--quick",action="store_true")
    args=p.parse_args()
    df=pd.read_csv(args.data).dropna(subset=["Category","Message"])
    y=df.Category.astype(str).str.lower().map({"spam":0,"ham":1})
    mask=y.notna(); X=df.loc[mask,"Message"].astype(str); y=y[mask].astype(int)
    if y.nunique()!=2: raise ValueError("Expected Category labels spam and ham.")
    xtr,xte,ytr,yte=train_test_split(X,y,test_size=.2,random_state=42,stratify=y)
    models={
      "LogisticRegression":(LogisticRegression(max_iter=1000,class_weight="balanced"),{"clf__C":[1.0]} if args.quick else {"clf__C":[.5,1,2]}),
      "LinearSVC":(LinearSVC(class_weight="balanced"),{"clf__C":[1.0]} if args.quick else {"clf__C":[.5,1,2]}),
      "MultinomialNB":(MultinomialNB(),{"clf__alpha":[.5,1.0]}),
      "RandomForest":(RandomForestClassifier(n_estimators=150,class_weight="balanced",random_state=42,n_jobs=-1),{"clf__max_depth":[None,30]} if not args.quick else {"clf__max_depth":[None]}),
      "ExtraTrees":(ExtraTreesClassifier(n_estimators=150,class_weight="balanced",random_state=42,n_jobs=-1),{"clf__max_depth":[None,30]} if not args.quick else {"clf__max_depth":[None]})
    }
    out=Path(args.output); out.mkdir(parents=True,exist_ok=True); results=[]
    for name,(clf,grid) in models.items():
        pipe=Pipeline([("tfidf",TfidfVectorizer(lowercase=True,stop_words="english",ngram_range=(1,2),min_df=2,max_features=100000)),("clf",clf)])
        cv=StratifiedKFold(n_splits=3 if args.quick else 5,shuffle=True,random_state=42)
        search=GridSearchCV(pipe,grid,cv=cv,scoring="f1_macro",n_jobs=-1)
        t=time.perf_counter(); search.fit(xtr,ytr); elapsed=time.perf_counter()-t
        pred=search.predict(xte)
        pr,rc,f1,_=precision_recall_fscore_support(yte,pred,average="binary",pos_label=0,zero_division=0)
        row={"model":name,"accuracy":accuracy_score(yte,pred),"spam_precision":pr,"spam_recall":rc,"spam_f1":f1,"training_seconds":elapsed,"best_params":search.best_params_}
        try:
            scores=-search.decision_function(xte) if hasattr(search,"decision_function") else search.predict_proba(xte)[:,0]
            row["spam_roc_auc"]=roc_auc_score((yte==0).astype(int),scores)
            row["spam_pr_auc"]=average_precision_score((yte==0).astype(int),scores)
        except Exception: pass
        row["confusion_matrix"]=confusion_matrix(yte,pred).tolist()
        row["classification_report"]=classification_report(yte,pred,output_dict=True,zero_division=0)
        results.append(row); print(name,row["spam_f1"])
        with open(out/f"{name.lower()}.pkl","wb") as f: pickle.dump(search.best_estimator_,f)
    results.sort(key=lambda r:r["spam_f1"],reverse=True)
    best=results[0]
    with open(out/"best_model.pkl","wb") as f: pickle.dump(pickle.load(open(out/f"{best['model'].lower()}.pkl","rb")),f)
    (out/"metrics.json").write_text(json.dumps({"dataset":args.data,"rows":len(df),"note":"Source dataset must be verified; supplied dataset is SMS-derived.","results":results,"best_model":best["model"]},indent=2))
    print("Best model:",best["model"],"F1:",best["spam_f1"])
if __name__=="__main__": main()
