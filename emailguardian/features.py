"""Deterministic, transparent structured features used alongside TF-IDF."""
from email.utils import parseaddr
from urllib.parse import urlsplit
import re
import pandas as pd
from emailguardian.text import clean_email_text

URL_RE=re.compile(r"https?://[^\s<>\]\[(){}\"']+|www\.[^\s<>\]\[(){}\"']+",re.I)
IP_URL_RE=re.compile(r"(?:https?://)?(?:www\.)?(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?",re.I)
SHORTENERS={"bit.ly","tinyurl.com","t.co","goo.gl","ow.ly","is.gd","buff.ly","cutt.ly","rb.gy"}
FREE_MAIL={"gmail.com","googlemail.com","yahoo.com","outlook.com","hotmail.com","live.com","icloud.com","proton.me","protonmail.com","aol.com"}
URGENCY=("urgent","immediately","asap","within 24 hours","act now","final notice","suspended","expires today")
CREDENTIALS=("password","passcode","otp","one-time code","verify your account","login","sign in","credentials")
FINANCIAL=("wire transfer","bank account","payment","invoice","gift card","payroll","bank details","fund transfer")
NUMERIC_COLUMNS=["subject_length","body_length","url_count","has_ip_url","has_shortener","sender_domain_length","sender_is_free_mail","reply_to_domain_mismatch","urgency_count","credential_count","financial_count","exclamation_count","uppercase_ratio","html_flag","attachment_count","header_auth_fail"]
MODEL_COLUMNS=["text","subject_feature","sender_domain",*NUMERIC_COLUMNS]

def _address_domain(value):
    _,address=parseaddr(str(value or ""));return address.rsplit("@",1)[-1].lower().strip() if "@" in address else ""
def _count(text,terms):
    t=text.lower();return sum(t.count(term) for term in terms)
def _host(url):
    try:return (urlsplit(url if "://" in url else "http://"+url).hostname or "").lower()
    except Exception:return ""
def _urls(subject,body,provided=None):
    found=URL_RE.findall(f"{subject} {body}")
    if isinstance(provided,list):found.extend(str(x) for x in provided if str(x).startswith(("http://","https://")))
    elif isinstance(provided,str):found.extend(URL_RE.findall(provided))
    return list(dict.fromkeys(found))
def add_structured_features(frame: pd.DataFrame)->pd.DataFrame:
    d=frame.copy()
    for col in ("subject","body","sender","reply_to"):
        if col not in d:d[col]=""
        d[col]=d[col].fillna("").astype(str)
    if "text" not in d:d["text"]=(d.subject+" "+d.body).map(clean_email_text)
    else:d["text"]=d["text"].fillna("").astype(str).map(clean_email_text)
    d["subject"]=d["subject"].map(clean_email_text)
    d["sender_domain"]=d.sender.map(_address_domain)
    d["subject_feature"]=d.subject.where(d.subject.str.len()>0,"no_subject_token")
    reply_domains=d.reply_to.map(_address_domain)
    d["subject_length"]=d.subject.str.len().astype(float)
    d["body_length"]=d.body.str.len().astype(float)
    url_lists=[_urls(s,b,row.get("urls")) for s,b,(_,row) in zip(d.subject,d.body,d.iterrows())]
    d["url_count"]=[float(len(x)) for x in url_lists]
    d["has_ip_url"]=[float(any(IP_URL_RE.search(u) for u in urls)) for urls in url_lists]
    d["has_shortener"]=[float(any(_host(u) in SHORTENERS for u in urls)) for urls in url_lists]
    d["sender_domain_length"]=d.sender_domain.str.len().astype(float)
    d["sender_is_free_mail"]=[float(x in FREE_MAIL) for x in d.sender_domain]
    d["sender_domain"]=d.sender_domain.where(d.sender_domain.str.len()>0,"unknownsender")
    d["reply_to_domain_mismatch"]=[float(bool(a and b and a!=b)) for a,b in zip(d.sender_domain,reply_domains)]
    d["urgency_count"]=[float(_count(x,URGENCY)) for x in d.text]
    d["credential_count"]=[float(_count(x,CREDENTIALS)) for x in d.text]
    d["financial_count"]=[float(_count(x,FINANCIAL)) for x in d.text]
    d["exclamation_count"]=[float(x.count("!")) for x in d.body]
    d["uppercase_ratio"]=[float(sum(c.isupper() for c in x)/max(1,sum(c.isalpha() for c in x))) for x in d.body]
    d["html_flag"]=[float(bool(re.search(r"<\s*(html|body|table|a|div)\b",x,re.I))) for x in d.body]
    if "attachment_count" not in d:d["attachment_count"]=0.0
    d["attachment_count"]=pd.to_numeric(d["attachment_count"],errors="coerce").fillna(0).clip(0,100).astype(float)
    headers=d["headers"] if "headers" in d else pd.Series([""]*len(d),index=d.index)
    d["header_auth_fail"]=[float(bool(re.search(r"(?:spf|dkim|dmarc)\s*=\s*(?:fail|softfail|permerror)",str(h),re.I))) for h in headers]
    for col in NUMERIC_COLUMNS:d[col]=pd.to_numeric(d[col],errors="coerce").fillna(0).astype(float)
    return d
