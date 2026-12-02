"""Load trained DL artifacts once per process and reuse them for inference."""
from pathlib import Path
import pickle

class DeepLearningPredictor:
    def __init__(self,root="artifacts/dl"):
        self.root=Path(root);self.models={};self.errors={};self.torch=None
        tf_names=[name for name in ("lstm","bilstm") if (self.root/f"{name}.keras").exists() and (self.root/f"{name}_tokenizer.pkl").exists()]
        if tf_names:
            try:
                import tensorflow as tf
                for name in tf_names:
                    mp=self.root/f"{name}.keras";tp=self.root/f"{name}_tokenizer.pkl"
                    try:self.models[name]=(tf.keras.models.load_model(mp),pickle.load(open(tp,"rb")))
                    except Exception as exc:self.errors[name]=type(exc).__name__
            except ImportError:self.errors["tensorflow"]="not_installed"
        bert=self.root/"distilbert"
        if (bert/"config.json").exists():
            try:
                import torch
                from transformers import AutoTokenizer,AutoModelForSequenceClassification
                self.torch=torch;tokenizer=AutoTokenizer.from_pretrained(bert);model=AutoModelForSequenceClassification.from_pretrained(bert);model.eval();self.models["distilbert"]=(model,tokenizer)
            except Exception as exc:self.errors["distilbert"]=type(exc).__name__
    @property
    def available(self):return bool(self.models)
    def predict(self,text: str):
        out={"available":False,"predictions":{}}
        for name,(model,tokenizer) in self.models.items():
            try:
                if name in {"lstm","bilstm"}:
                    import tensorflow as tf
                    seq=tf.keras.preprocessing.sequence.pad_sequences(tokenizer.texts_to_sequences([text]),maxlen=400,padding="post",truncating="post")
                    p=float(model.predict(seq,verbose=0).ravel()[0]);out["predictions"][name]={"prediction":"Legitimate" if p>=.5 else "Malicious","malicious_score":1-p,"legitimate_score":p}
                else:
                    inputs=tokenizer(text,return_tensors="pt",truncation=True,max_length=256)
                    with self.torch.no_grad():probs=self.torch.softmax(model(**inputs).logits,dim=1)[0].tolist()
                    out["predictions"][name]={"prediction":"Malicious" if probs[0]>=probs[1] else "Legitimate","malicious_score":float(probs[0]),"legitimate_score":float(probs[1])}
            except Exception as exc:self.errors[name]=type(exc).__name__
        out["available"]=bool(out["predictions"]);out["errors"]=self.errors
        return out
