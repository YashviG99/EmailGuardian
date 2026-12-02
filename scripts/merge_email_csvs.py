"""Merge selected normalized email corpus CSVs while retaining source provenance."""
import argparse
from pathlib import Path
import pandas as pd
from emailguardian.datasets import load_email_dataset

def main():
 p=argparse.ArgumentParser();p.add_argument('--input',action='append',required=True,help='Input CSV path; repeat for each reviewed corpus file.');p.add_argument('--output',default='data/raw/email_corpus.csv');a=p.parse_args()
 frames=[]
 for item in a.input:
  df=load_email_dataset(item);df['source_dataset']=Path(item).stem
  frames.append(df)
 merged=pd.concat(frames,ignore_index=True,sort=False)
 if 'label' not in merged or 'body' not in merged:raise SystemExit('Each input must have a supported label and email body column.')
 out=Path(a.output);out.parent.mkdir(parents=True,exist_ok=True);merged.to_csv(out,index=False)
 print({'output':str(out),'rows':len(merged),'labels':merged.label.astype(str).value_counts().to_dict(),'sources':merged.source_dataset.value_counts().to_dict(),'columns':list(merged.columns)})
 print('Check each source label convention and rights before training. Numeric convention expected by this project: 1=malicious, 0=legitimate.')
if __name__=='__main__':main()
