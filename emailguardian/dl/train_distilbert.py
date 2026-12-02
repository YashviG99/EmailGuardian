"""Fine-tune DistilBERT with distinct train, validation and held-out test data."""
from pathlib import Path
import argparse,json,time,inspect
import numpy as np
from emailguardian.datasets import load_email_dataset,prepare_dataset,split_dataset

def main():
 from datasets import Dataset
 from transformers import AutoTokenizer,AutoModelForSequenceClassification,TrainingArguments,Trainer,DataCollatorWithPadding,set_seed
 from sklearn.metrics import accuracy_score,precision_recall_fscore_support,average_precision_score,roc_auc_score,brier_score_loss
 set_seed(42)
 p=argparse.ArgumentParser();p.add_argument("--data",required=True);p.add_argument("--model",default="distilbert-base-uncased");p.add_argument("--epochs",type=int,default=2);p.add_argument("--output",default="artifacts/dl/distilbert");a=p.parse_args()
 df=prepare_dataset(load_email_dataset(a.data));train_idx,test_idx,test_strategy=split_dataset(df);train_df=df.iloc[train_idx].reset_index(drop=True);fit_idx,val_idx,val_strategy=split_dataset(train_df,test_size=.15)
 fit=train_df.iloc[fit_idx][["text","target"]].rename(columns={"target":"label"});val=train_df.iloc[val_idx][["text","target"]].rename(columns={"target":"label"});test=df.iloc[test_idx][["text","target"]].rename(columns={"target":"label"})
 tokenizer=AutoTokenizer.from_pretrained(a.model)
 def enc(batch):return tokenizer(batch["text"],truncation=True,max_length=256)
 fit_ds=Dataset.from_pandas(fit.reset_index(drop=True)).map(enc,batched=True);val_ds=Dataset.from_pandas(val.reset_index(drop=True)).map(enc,batched=True);test_ds=Dataset.from_pandas(test.reset_index(drop=True)).map(enc,batched=True)
 model=AutoModelForSequenceClassification.from_pretrained(a.model,num_labels=2)
 def metrics(e):
  logits,labels=e;logits=logits.astype(float);logits-=logits.max(axis=1,keepdims=True);prob=np.exp(logits);prob/=prob.sum(axis=1,keepdims=True);p_mal=prob[:,0];pred=np.argmax(logits,axis=1);truth=(labels==0).astype(int);predmal=(pred==0).astype(int)
  pr,rc,f1,_=precision_recall_fscore_support(truth,predmal,average="binary",zero_division=0)
  return {"accuracy":float(accuracy_score(truth,predmal)),"malicious_precision":float(pr),"malicious_recall":float(rc),"malicious_f1":float(f1),"pr_auc":float(average_precision_score(truth,p_mal)),"roc_auc":float(roc_auc_score(truth,p_mal)),"brier_score":float(brier_score_loss(truth,p_mal)),"false_positive_rate":float(((predmal==1)&(truth==0)).sum()/max(1,(truth==0).sum()))}
 kwargs={"output_dir":a.output,"num_train_epochs":a.epochs,"per_device_train_batch_size":8,"per_device_eval_batch_size":16,"learning_rate":2e-5,"weight_decay":.01,"save_strategy":"epoch","load_best_model_at_end":True,"metric_for_best_model":"eval_loss","save_total_limit":2,"report_to":"none"}
 eval_key="eval_strategy" if "eval_strategy" in inspect.signature(TrainingArguments).parameters else "evaluation_strategy";kwargs[eval_key]="epoch"
 args=TrainingArguments(**kwargs);trainer=Trainer(model=model,args=args,train_dataset=fit_ds,eval_dataset=val_ds,tokenizer=tokenizer,data_collator=DataCollatorWithPadding(tokenizer),compute_metrics=metrics)
 start=time.perf_counter();trainer.train();training_seconds=time.perf_counter()-start
 pred_start=time.perf_counter();pred_output=trainer.predict(test_ds);inference_seconds=time.perf_counter()-pred_start;test_metrics=pred_output.metrics
 Path(a.output).mkdir(parents=True,exist_ok=True);trainer.save_model(a.output);tokenizer.save_pretrained(a.output)
 model_bytes=sum(x.stat().st_size for x in Path(a.output).rglob("*") if x.is_file())
 result={"model":"distilbert","test_split_strategy":test_strategy,"validation_split_strategy":val_strategy,"training_seconds":training_seconds,"avg_inference_ms_per_email":inference_seconds/max(1,len(test))*1000,"model_size_mb":round(model_bytes/1024/1024,3),"threshold":.5,"threshold_calibrated":False,"metrics":test_metrics,"note":"Metrics describe only the supplied corpus; softmax outputs are not calibrated probabilities."}
 Path(a.output,"metrics.json").write_text(json.dumps(result,indent=2,default=float));print(json.dumps(result,indent=2,default=float))
if __name__=="__main__":main()
