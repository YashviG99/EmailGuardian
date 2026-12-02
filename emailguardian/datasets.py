"""Dataset loading, deduplication and leakage-aware splitting for email corpora."""
from __future__ import annotations
import hashlib, re
from pathlib import Path
import pandas as pd
from email import policy
from email.parser import BytesParser
from sklearn.model_selection import GroupShuffleSplit, train_test_split

MALICIOUS={"spam","spam email","phishing","phishing email","spear_phishing","bec","malicious","fraud","1","1.0"}
BENIGN={"ham","legitimate","legitimate email","benign","clean","safe","safe email","0","0.0"}

def parse_eml(path: Path, label: str, campaign_id: str|None=None) -> dict:
    msg=BytesParser(policy=policy.default).parsebytes(path.read_bytes())
    body=[]
    if msg.is_multipart():
        for part in msg.walk():
            if part.get_content_type()=="text/plain" and not part.get_filename():
                try: body.append(part.get_content())
                except Exception: pass
    else:
        try: body=[msg.get_content()]
        except Exception: body=[""]
    if not any(str(x).strip() for x in body):
        html=msg.get_body(preferencelist=("html",)) if msg.is_multipart() else msg
        if html and html.get_content_type()=="text/html":
            from emailguardian.text import clean_email_text
            try:body=[clean_email_text(str(html.get_content()))]
            except Exception:pass
    return {"label":label,"subject":str(msg.get("Subject", "")),"body":"\n".join(map(str,body)),
            "sender":str(msg.get("From","")),"reply_to":str(msg.get("Reply-To","")),
            "campaign_id":campaign_id or "","timestamp":str(msg.get("Date","")),"source_file":path.name}

def load_email_dataset(path: str|Path) -> pd.DataFrame:
    p=Path(path)
    if p.is_dir():
        rows=[]
        for cls in ("legitimate","ham","benign","phishing","spam","malicious","bec"):
            folder=p/cls
            if folder.exists():
                label="legitimate" if cls in {"legitimate","ham","benign"} else cls
                for f in folder.rglob("*.eml"):
                    try:
                        campaign=f.parent.name if f.parent!=folder else ""
                        rows.append(parse_eml(f,label,campaign))
                    except Exception: continue
        if not rows: raise ValueError("No labelled .eml folders found. Use legitimate/, phishing/, spam/ or bec/ subfolders.")
        return pd.DataFrame(rows)
    try:df=pd.read_csv(p,low_memory=False)
    except UnicodeDecodeError:df=pd.read_csv(p,low_memory=False,encoding="latin-1")
    aliases={"Category":"label","category":"label","class":"label","Email Type":"label","email_type":"label","Message":"body","message":"body","Email Text":"body","email_text":"body","text":"body","content":"body","Subject":"subject","From":"sender","date":"timestamp","Date":"timestamp","template_id":"campaign_id","template":"campaign_id","group_id":"campaign_id"}
    df=df.rename(columns={k:v for k,v in aliases.items() if k in df.columns and v not in df.columns})
    if "label" not in df.columns or "body" not in df.columns:
        raise ValueError("CSV must contain a label/category/class column and body/text/message column.")
    for col in ("subject","sender","reply_to","campaign_id","timestamp"):
        if col not in df: df[col]=""
    return df

def prepare_dataset(df: pd.DataFrame, near_duplicate_threshold: float|None=.97) -> pd.DataFrame:
    d=df.copy(); d["body"]=d.body.fillna("").astype(str); d["subject"]=d.subject.fillna("").astype(str)
    d["text"]=(d.subject+"\n"+d.body).str.strip()
    d["label_norm"]=d.label.astype(str).str.lower().str.strip()
    d["target"]=d.label_norm.map(lambda x: 0 if x in MALICIOUS else 1 if x in BENIGN else None)
    d=d.dropna(subset=["target"]); d["target"]=d.target.astype(int)
    d=d[d.text.str.len()>0]
    eligible_rows=len(d)
    d["dedupe_hash"]=d.text.str.lower().str.replace(r"\s+"," ",regex=True).map(lambda x:hashlib.sha256(x.encode()).hexdigest())
    conflicts=d.groupby("dedupe_hash").target.nunique()
    conflict_hashes=set(conflicts[conflicts>1].index)
    conflict_rows=int(d.dedupe_hash.isin(conflict_hashes).sum())
    d=d.loc[~d.dedupe_hash.isin(conflict_hashes)]
    after_conflicts=len(d)
    d=d.drop_duplicates("dedupe_hash").reset_index(drop=True)
    exact_removed=after_conflicts-len(d)
    near_removed=0
    if near_duplicate_threshold is not None and len(d)>1:
        drop_mask=[False]*len(d)
        for label in (0,1):
            idxs=d.index[d.target==label].tolist()
            local=_near_duplicate_mask(d.loc[idxs,"text"].tolist(),near_duplicate_threshold)
            for idx,flag in zip(idxs,local): drop_mask[idx]=flag
        near_removed=sum(drop_mask); d=d.loc[[not x for x in drop_mask]].reset_index(drop=True)
    d.attrs["eligible_rows_before_deduplication"]=eligible_rows
    d.attrs["conflicting_duplicate_rows_removed"]=conflict_rows
    d.attrs["exact_duplicate_rows_removed"]=exact_removed
    d.attrs["near_duplicate_rows_removed"]=near_removed
    if d.target.nunique()!=2: raise ValueError("After label mapping, both malicious and legitimate classes must be present.")
    if "timestamp" in d.columns:
        d["_parsed_timestamp"]=pd.to_datetime(d["timestamp"],errors="coerce",utc=True)
        if d["_parsed_timestamp"].notna().all():d=d.sort_values("_parsed_timestamp").reset_index(drop=True)
    return d

def split_dataset(df: pd.DataFrame, test_size=.2, random_state=42):
    if "_parsed_timestamp" in df.columns and df["_parsed_timestamp"].notna().all():
        cut=max(1,min(len(df)-1,int(len(df)*(1-test_size))))
        tr=list(range(cut));te=list(range(cut,len(df)))
        if df.iloc[tr].target.nunique()<2 or df.iloc[te].target.nunique()<2:
            raise ValueError("Chronological holdout does not contain both classes. Collect more time-diverse examples or use a documented campaign split.")
        return tr,te,"time_based_split"
    groups=df.campaign_id.fillna("").astype(str)
    if groups.ne("").any():
        if groups.nunique()==1:raise ValueError("Only one campaign/thread group is present; a leakage-safe holdout cannot be created.")
        # Empty campaign IDs are replaced by unique IDs to avoid merging unrelated records.
        groups=[g if g else f"row-{i}" for i,g in enumerate(groups)]
        if len(set(groups))<3:raise ValueError("Campaign-aware splitting requires at least three distinct groups; add metadata or use a documented stratified split.")
        splitter=GroupShuffleSplit(n_splits=1,test_size=test_size,random_state=random_state)
        tr,te=next(splitter.split(df.text,df.target,groups))
        if df.iloc[tr].target.nunique()<2 or df.iloc[te].target.nunique()<2:
            raise ValueError("Campaign-aware split does not contain both classes. Add more campaigns or use a documented stratified split.")
        return tr,te,"campaign_group_split"
    tr,te=train_test_split(range(len(df)),test_size=test_size,random_state=random_state,stratify=df.target)
    return tr,te,"stratified_random_split_no_campaign_metadata"


def _near_duplicate_mask(texts: list[str],threshold: float) -> list[bool]:
    """Conservative word-shingle SimHash/LSH near-duplicate filter."""
    import re,hashlib
    import numpy as np
    from collections import defaultdict
    if not 0.8<=threshold<=1:raise ValueError("near_duplicate_threshold must be between 0.8 and 1.0")
    buckets=[defaultdict(list) for _ in range(4)];signatures=[];dropped=[False]*len(texts)
    max_distance=max(0,int((1-threshold)*64+0.5))
    for idx,text in enumerate(texts):
        words=re.findall(r"[a-z0-9]+",str(text).lower())[:300]
        shingles=[" ".join(words[i:i+3]) for i in range(max(0,len(words)-2))] or [" ".join(words)]
        packed=b"".join(hashlib.blake2b(sh.encode(),digest_size=8).digest() for sh in shingles)
        bits=np.unpackbits(np.frombuffer(packed,dtype=np.uint8)).reshape(-1,64)
        ones=bits.sum(axis=0);sig=0
        for bit,count in enumerate(ones):
            if count*2>=len(shingles):sig|=(1<<bit)
        candidates=set()
        for band in range(4):candidates.update(buckets[band].get((sig>>(band*16))&0xffff,[]))
        if any((sig^signatures[j]).bit_count()<=max_distance for j in candidates):
            dropped[idx]=True;continue
        signatures.append(sig);stored_idx=len(signatures)-1
        for band in range(4):buckets[band][(sig>>(band*16))&0xffff].append(stored_idx)
    return dropped
