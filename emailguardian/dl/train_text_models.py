"""Train LSTM or BiLSTM with a separate validation and held-out test partition."""
from pathlib import Path
import argparse,json,pickle,time
import numpy as np
from emailguardian.datasets import load_email_dataset,prepare_dataset,split_dataset

def main():
 import tensorflow as tf
 from tensorflow.keras.preprocessing.text import Tokenizer
 from tensorflow.keras.preprocessing.sequence import pad_sequences
 from sklearn.metrics import classification_report,confusion_matrix,average_precision_score,roc_auc_score,f1_score,precision_score,recall_score,brier_score_loss
 from sklearn.calibration import calibration_curve
 p=argparse.ArgumentParser();p.add_argument("--data",required=True);p.add_argument("--model",choices=["lstm","bilstm"],default="lstm");p.add_argument("--epochs",type=int,default=8);p.add_argument("--output",default="artifacts/dl");a=p.parse_args()
 tf.keras.utils.set_random_seed(42)
 df=prepare_dataset(load_email_dataset(a.data));train_idx,test_idx,test_strategy=split_dataset(df);train_df=df.iloc[train_idx].reset_index(drop=True);fit_idx,val_idx,val_strategy=split_dataset(train_df,test_size=.15)
 fit_df=train_df.iloc[fit_idx];val_df=train_df.iloc[val_idx];test_df=df.iloc[test_idx]
 tok=Tokenizer(num_words=50000,oov_token="<OOV>");tok.fit_on_texts(fit_df.text.tolist())
 def seq(frame):return pad_sequences(tok.texts_to_sequences(frame.text.tolist()),maxlen=400,padding="post",truncating="post")
 Xfit=seq(fit_df);Xval=seq(val_df);Xtest=seq(test_df)
 inp=tf.keras.Input(shape=(400,));x=tf.keras.layers.Embedding(50000,128,mask_zero=True)(inp)
 x=tf.keras.layers.LSTM(64)(x) if a.model=="lstm" else tf.keras.layers.Bidirectional(tf.keras.layers.LSTM(64))(x)
 x=tf.keras.layers.Dropout(.35)(x);out=tf.keras.layers.Dense(1,activation="sigmoid")(x);model=tf.keras.Model(inp,out)
 model.compile(optimizer="adam",loss="binary_crossentropy",metrics=[tf.keras.metrics.Precision(name="precision"),tf.keras.metrics.Recall(name="recall")])
 start=time.perf_counter();history=model.fit(Xfit,fit_df.target.to_numpy(),validation_data=(Xval,val_df.target.to_numpy()),epochs=a.epochs,batch_size=32,callbacks=[tf.keras.callbacks.EarlyStopping(patience=2,restore_best_weights=True)]);training_seconds=time.perf_counter()-start
 inf_start=time.perf_counter();p_legit=model.predict(Xtest,verbose=0).ravel();latency=(time.perf_counter()-inf_start)/max(1,len(Xtest))*1000
 p_mal=1-p_legit;truth=(test_df.target.to_numpy()==0).astype(int);pred=(p_mal>=.5).astype(int)
 outdir=Path(a.output);outdir.mkdir(parents=True,exist_ok=True);model_path=outdir/f"{a.model}.keras";model.save(model_path);pickle.dump(tok,open(outdir/f"{a.model}_tokenizer.pkl","wb"))
 frac,mean=calibration_curve(truth,p_mal,n_bins=10,strategy="quantile") if len(set(p_mal))>2 else ([],[])
 metrics={"model":a.model,"test_split_strategy":test_strategy,"validation_split_strategy":val_strategy,"malicious_precision":float(precision_score(truth,pred,zero_division=0)),"malicious_recall":float(recall_score(truth,pred,zero_division=0)),"malicious_f1":float(f1_score(truth,pred,zero_division=0)),"pr_auc":float(average_precision_score(truth,p_mal)),"roc_auc":float(roc_auc_score(truth,p_mal)),"false_positive_rate":float(((pred==1)&(truth==0)).sum()/max(1,(truth==0).sum())),"brier_score":float(brier_score_loss(truth,p_mal)),"avg_inference_ms_per_email":float(latency),"training_seconds":float(training_seconds),"model_size_mb":round(model_path.stat().st_size/1024/1024,3),"threshold":.5,"threshold_calibrated":False,"confusion_matrix":confusion_matrix(truth,pred).tolist(),"report":classification_report(truth,pred,output_dict=True,zero_division=0),"calibration_curve":{"mean_predicted_probability":[float(x) for x in mean],"fraction_positive":[float(x) for x in frac]},"history":{k:[float(x) for x in v] for k,v in history.history.items()},"note":"Metrics describe only the supplied corpus; sigmoid outputs are not calibrated probabilities."}
 (outdir/f"{a.model}_metrics.json").write_text(json.dumps(metrics,indent=2));print(json.dumps(metrics,indent=2))
if __name__=="__main__":main()
