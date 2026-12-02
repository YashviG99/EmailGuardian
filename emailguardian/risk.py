"""GuardianRisk-X v1: transparent evidence fusion, not a calibrated probability."""
from emailguardian.intelligence.url import analyze_urls
from emailguardian.intelligence.sender import analyze_sender
from emailguardian.intelligence.headers import analyze_headers
from emailguardian.intelligence.content import analyze_content
from emailguardian.intelligence.bec import analyze_bec

LEVELS=[(20,"Low"),(40,"Moderate"),(60,"Elevated"),(80,"High"),(101,"Critical")]

def assess_email(subject: str,body: str,sender: str|None=None,reply_to: str|None=None,urls: list[str]|None=None,headers: dict[str,str]|None=None,model_outputs: dict|None=None,attachments: list[dict]|None=None,trusted_authentication: dict|None=None,external_url_results: list[dict]|None=None)->dict:
 text=f"{subject}\n{body}"; url_results=analyze_urls(text,urls); sender_result=analyze_sender(sender,reply_to); header_result=analyze_headers(headers); content_result=analyze_content(text); bec_result=analyze_bec(text)
 attachment_reports=attachments or []
 components={"content":content_result,"urls":url_results,"sender":sender_result,"headers":header_result,"bec":bec_result,"attachments":attachment_reports}
 evidence=[];observations=[]
 def add(category,findings,default="medium"):
  for item in findings:
   if isinstance(item,dict): entry={"category":category,"indicator":item.get("indicator","indicator"),"severity":item.get("severity",default),"detail":item.get("matched_text",item.get("matches","Evidence indicator detected"))}
   else: entry={"category":category,"indicator":str(item),"severity":default,"detail":str(item)}
   (observations if entry["severity"] in {"info","low"} else evidence).append(entry)
 add("content",content_result.get("findings",[])); add("url",[f for u in url_results for f in u.get("findings",[])],"high"); add("sender",sender_result.get("findings",[]),"high"); add("headers",header_result.get("findings",[])); add("bec",bec_result.get("findings",[]))
 for item in attachment_reports:
  if item.get("findings") or item.get("risk")=="high": evidence.append({"category":"attachment","indicator":"static_attachment_indicator","severity":"high","detail":", ".join(item.get("findings",[])) or item.get("risk","review")})
 # Only results produced by the server-side trusted-MTA path can affect authentication risk.
 trusted_auth_score=None
 if trusted_authentication and trusted_authentication.get("trusted_transport_context_supplied"):
  statuses=[trusted_authentication.get(k,{}).get("status") for k in ("spf","dkim","dmarc")]
  verified=[x for x in statuses if x and x not in {"unavailable","not_checked","not_verifiable","record_not_found","lookup_error","error"}]
  if verified:
   trusted_auth_score=max([75 if x in {"fail","fail_or_not_aligned","permerror"} else 40 if x=="softfail" else 0 for x in verified])
   for mechanism in ("spf","dkim","dmarc"):
    status=trusted_authentication.get(mechanism,{}).get("status")
    if status in {"fail","fail_or_not_aligned","permerror","softfail"}:
     evidence.append({"category":"trusted_authentication","indicator":f"verified_{mechanism}_{status}","severity":"high","detail":f"Trusted receiving-MTA verification reports {mechanism.upper()} status: {status}."})
 # A provider match is positive evidence; no match or provider outage is not proof of safety.
 reputation_score=None
 reputation_evidence=[]
 for item in external_url_results or []:
  rep=item.get("reputation",{});url=item.get("url","")
  for provider in rep.get("results",[]):
   status=provider.get("status");score=None
   if status in {"match","cached_match"} or (provider.get("provider")=="urlhaus" and status=="online"):score=95
   elif provider.get("provider")=="virustotal" and status=="found":
    stats=provider.get("stats",{});score=95 if int(stats.get("malicious",0) or 0)>0 else 75 if int(stats.get("suspicious",0) or 0)>0 else None
   if score is not None:
    reputation_score=max(reputation_score or 0,score)
    reputation_evidence.append({"category":"url_reputation","indicator":f"{provider.get('provider')}_threat_match","severity":"high","detail":f"A configured reputation provider reported a threat indicator for an extracted URL ({provider.get('provider')})."})
 evidence.extend(reputation_evidence)
 # Component inputs are normalized to 0..100. Missing inputs are excluded, not treated as clean.
 signals={"content":max(0,min(100,float(content_result.get("score",0)))),"sender":max(0,min(100,float(sender_result.get("score",0)))) if sender else None,"headers":max(0,min(100,float(header_result.get("score",0)))) if header_result.get("available") else None,"trusted_authentication":trusted_auth_score,"url_reputation":reputation_score,"url":max([max(0,min(100,float(x.get("score",0)))) for x in url_results],default=None),"bec":min(100,25*len(bec_result.get("findings",[]))),"attachment":max([75 if x.get("risk")=="high" else 5 if x.get("risk")=="no_static_indicator" else None for x in attachment_reports if x.get("risk")!="unknown"],default=None)}
 model_outputs=model_outputs or {}; ml=model_outputs.get("ml",{}); dl=model_outputs.get("dl",{})
 if isinstance(ml,dict) and ml.get("available"):
  score=ml.get("malicious_score")
  if score is None and ml.get("prediction") in {"Spam","Phishing","Malicious","Suspicious","BEC"}: score=.7
  if score is None and ml.get("prediction") in {"Ham","Legitimate"}: score=.3
  if score is not None: signals["ml"]=max(0,min(100,float(score)*100))
 dl_predictions=dl.get("predictions",{}) if isinstance(dl,dict) else {}
 if isinstance(dl,dict) and dl.get("available") and dl_predictions:
  dl_scores=[float(v["malicious_score"]) for v in dl_predictions.values() if isinstance(v,dict) and v.get("malicious_score") is not None]
  if dl_scores: signals["dl"]=max(0,min(100,(sum(dl_scores)/len(dl_scores))*100))
 weights={"content":.12,"sender":.10,"headers":.06,"trusted_authentication":.10,"url":.12,"url_reputation":.15,"bec":.10,"attachment":.08,"ml":.10,"dl":.07}
 present={k:v for k,v in signals.items() if v is not None}; active=sum(weights[k] for k in present); weighted=sum(weights[k]*v for k,v in present.items())/active if active else 0
 peak=max(present.values(),default=0); score=round(min(100,.65*weighted+.35*peak))
 if evidence and score<15: score=15
 level=next(label for limit,label in LEVELS if score<limit)
 missing=[k for k in ("sender","headers","trusted_authentication","url","url_reputation","attachment","ml","dl") if k not in present]
 conflicts=[]
 ml_mal=ml.get("malicious_score") if isinstance(ml,dict) else None
 if ml_mal is None and isinstance(ml,dict):
  if ml.get("prediction") in {"Spam","Phishing","Malicious","Suspicious","BEC"}:ml_mal=.7
  elif ml.get("prediction") in {"Ham","Legitimate"}:ml_mal=.3
 dl_mal=signals.get("dl",None)
 dl_classes={float(v["malicious_score"])>=.5 for v in dl_predictions.values() if isinstance(v,dict) and v.get("malicious_score") is not None}
 if len(dl_classes)>1:conflicts.append("Available DL models disagree; manual review is recommended.")
 if ml_mal is not None and dl_mal is not None and ((float(ml_mal)>=.5)!=(dl_mal>=50)):
  conflicts.append("ML and DL predictions disagree; manual review is recommended.")
 if conflicts:evidence.append({"category":"model_consistency","indicator":"model_prediction_conflict","severity":"high","detail":" ".join(conflicts)})
 uncertainty="High" if conflicts or len(missing)>=4 else "Moderate" if len(missing)>=2 else "Needs empirical calibration"
 classification="Conflicting model signals" if conflicts else "High-risk indicators" if score>=60 else "Suspicious indicators" if score>=35 else "No strong indicators detected"
 recommendations=[]
 if evidence: recommendations += ["Do not open links or attachments based solely on this analysis.","Verify payment, credential or account-change requests through a separate trusted channel."]
 else: recommendations.append("No strong indicators were detected; this does not establish that the email is safe.")
 if missing: recommendations.append("Evidence missing for: "+", ".join(missing)+". Missing evidence is not a positive safety signal.")
 components["trusted_authentication"]=trusted_authentication
 components["url_reputation"]=external_url_results or []
 return {"classification":classification,"risk_score":score,"risk_level":level,"uncertainty":uncertainty,"evidence":evidence,"observations":observations,"recommendations":recommendations,"components":components,"signals":signals,"model_outputs":model_outputs,"methodology":{"name":"GuardianRisk-X v1","aggregation":"weighted mean of available normalized indicators blended 65% with maximum available signal at 35%","weights":weights,"calibrated":False},"model_conflicts":conflicts,"disclaimer":"Heuristic evidence-fusion score, not a calibrated probability or proof of maliciousness. A lack of detected indicators does not prove safety."}
