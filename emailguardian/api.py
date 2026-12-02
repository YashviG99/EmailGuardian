from __future__ import annotations
import os, json, csv, io, time, uuid, logging, hmac
from contextlib import asynccontextmanager
from dotenv import load_dotenv
load_dotenv()
from emailguardian.logging_config import configure_logging
configure_logging()
from collections import defaultdict, deque
from pathlib import Path
from email import policy
from email.parser import BytesParser
from email.utils import parseaddr
from fastapi import FastAPI, HTTPException, UploadFile, File, Depends, Header, Request, Query, Form
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, Field, field_validator
from sqlalchemy.orm import Session
from emailguardian.schemas import AnalyzeRequest,AIExplainRequest
from emailguardian.risk import assess_email
from emailguardian.ml import LegacyMLPredictor
from emailguardian.ai_analyst import explain_findings
from emailguardian.text import extract_urls
from emailguardian.security.attachments import inspect_attachment
from emailguardian.security.auth import create_token, decode_token
from emailguardian.db.session import init_db, get_db
from emailguardian.db import crud

@asynccontextmanager
async def lifespan(application: FastAPI):
    try:
        init_db()
        admin_email=os.getenv("ADMIN_EMAIL","").strip().lower(); admin_password=os.getenv("ADMIN_PASSWORD")
        if admin_email and admin_password:
            if len(admin_password)<12 or admin_password.lower().startswith("replace-with") or admin_email.lower().endswith("@example.com"):
                raise ValueError("Set a real ADMIN_EMAIL and ADMIN_PASSWORD of at least 12 characters; do not use placeholders.")
            from emailguardian.db.models import User
            from emailguardian.db.session import SessionLocal
            db=SessionLocal()
            try:
                if not db.query(User).filter_by(email=admin_email.lower()).first():
                    from emailguardian.security.auth import hash_password
                    db.add(User(email=admin_email.lower(),password_hash=hash_password(admin_password),role="admin")); db.commit()
            finally: db.close()
    except Exception as exc:
        application.state.db_error=type(exc).__name__
        logging.getLogger("emailguardian.startup").exception(
            "Database initialization failed; refusing to start"
        )
        raise
    yield

app=FastAPI(title="EmailGuardian AI",version="3.0.0",description="Explainable email threat investigation. Risk scores are triage indicators, not proof or calibrated probabilities.",lifespan=lifespan)
origins=[x.strip() for x in os.getenv("CORS_ORIGINS","http://localhost:5173").split(",") if x.strip()]
app.add_middleware(CORSMiddleware,allow_origins=origins,allow_credentials=True,allow_methods=["GET","POST","DELETE","OPTIONS"],allow_headers=["Authorization","Content-Type"])
predictor=LegacyMLPredictor()
try:
 from emailguardian.dl.inference import DeepLearningPredictor
 dl_predictor=DeepLearningPredictor()
except Exception: dl_predictor=None

# Basic per-process abuse throttle. Use an API gateway/WAF for distributed production limits.
_requests=defaultdict(deque)
@app.middleware("http")
async def basic_rate_limit(request: Request, call_next):
    request_id=str(uuid.uuid4()); start=time.perf_counter(); ip=request.client.host if request.client else "unknown"
    content_length=request.headers.get("content-length")
    if content_length:
        try:
            if int(content_length)>int(os.getenv("MAX_REQUEST_BYTES","30000000")):return JSONResponse(status_code=413,content={"detail":"Request exceeds the configured request-size limit."})
        except ValueError:return JSONResponse(status_code=400,content={"detail":"Invalid Content-Length header."})
    if request.url.path not in {"/health","/ready","/docs","/openapi.json"}:
        now=time.time(); q=_requests[ip]
        while q and now-q[0]>60:q.popleft()
        if len(q)>=120:return JSONResponse(status_code=429,content={"detail":"Rate limit exceeded. Try again later."})
        q.append(now)
    try:
        response=await call_next(request); response.headers["X-Request-ID"]=request_id
        logging.getLogger("emailguardian.http").info("request_completed",extra={"request_id":request_id,"method":request.method,"path":request.url.path,"status_code":response.status_code,"duration_ms":round((time.perf_counter()-start)*1000,2)})
        return response
    except Exception:
        logging.getLogger("emailguardian.http").exception("request_failed",extra={"request_id":request_id,"method":request.method,"path":request.url.path,"duration_ms":round((time.perf_counter()-start)*1000,2)})
        raise

def current_user(authorization: str|None=Header(default=None),db: Session=Depends(get_db)):
    if not authorization:return None
    if not authorization.lower().startswith("bearer "):raise HTTPException(401,"Invalid authorization scheme.")
    try: payload=decode_token(authorization.split(" ",1)[1]); user=db.query(__import__('emailguardian.db.models',fromlist=['User']).User).filter_by(id=int(payload["sub"])).first()
    except Exception: raise HTTPException(401,"Invalid or expired access token.")
    if not user:raise HTTPException(401,"User no longer exists.")
    return user

def require_user(user=Depends(current_user)):
    if not user:raise HTTPException(401,"Authentication required.")
    return user

def require_admin(user=Depends(require_user)):
    if user.role!="admin":raise HTTPException(403,"Administrator role required.")
    return user

class AuthRequest(BaseModel):
    email: str=Field(min_length=5,max_length=320); password: str=Field(min_length=12,max_length=128)
    @field_validator("email")
    @classmethod
    def valid_email(cls,value):
        import re
        value=value.strip().lower()
        if not re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+",value):raise ValueError("A valid email address is required.")
        return value
class FeedbackRequest(BaseModel):
    label: str=Field(pattern="^(spam|ham|phishing|legitimate|review|bec)$"); comment: str=Field(default="",max_length=1000); scan_id: int|None=None
class BatchRequest(BaseModel):
    records: list[dict]=Field(min_length=1)
    @field_validator("records")
    @classmethod
    def validate_records(cls,rows):
        if len(rows)>10000:raise ValueError("At most 10,000 records are accepted per request.")
        for index,row in enumerate(rows):
            if not isinstance(row,dict):raise ValueError(f"Record {index} must be an object.")
            if len(str(row.get("body", "")))>200000:raise ValueError(f"Record {index} body exceeds 200,000 characters.")
            if len(str(row.get("subject", "")))>998:raise ValueError(f"Record {index} subject is too long.")
            if len(row.get("urls",[]) or [])>50:raise ValueError(f"Record {index} has too many URLs.")
        return rows
class BehaviorRequest(BaseModel): records: list[dict]=Field(min_length=10,max_length=5000)

@app.get("/health")
def health():
    return {"status":"ok","ml_available":predictor.available,"ml_error":predictor.load_error,"dl_available":bool(dl_predictor and dl_predictor.available),"database":"configured" if not getattr(app.state,"db_error",None) else "unavailable","version":"3.0.0"}

@app.get("/ready")
def readiness(db: Session=Depends(get_db)):
    try:
        from sqlalchemy import text
        db.execute(text("SELECT 1"))
        import redis
        redis.Redis.from_url(os.getenv("REDIS_URL","redis://localhost:6379/0"),socket_connect_timeout=2).ping()
        return {"ready":True,"database":"available","redis":"available"}
    except Exception as exc:raise HTTPException(503,detail={"ready":False,"dependency_error":type(exc).__name__})

@app.get("/models")
def models():
    return {"ml":{"available":predictor.available,"label_mode":predictor.label_mode,"load_error":predictor.load_error},"deep_learning":{"available":bool(dl_predictor and dl_predictor.available)},"llm":{"available":bool(os.getenv('LLM_API_KEY')),"provider":"OpenAI-compatible endpoint" if os.getenv('LLM_API_KEY') else None},"threat_feeds":{"virustotal":bool(os.getenv('VIRUSTOTAL_API_KEY')),"urlhaus":bool(os.getenv('URLHAUS_AUTH_KEY')),"google_safe_browsing":bool(os.getenv('GOOGLE_SAFE_BROWSING_API_KEY')),"google_webrisk":bool(os.getenv('GOOGLE_WEBRISK_API_KEY')),"urlscan":bool(os.getenv('URLSCAN_API_KEY'))}}

@app.get("/models/compare")
def model_compare():
    candidates=[Path("artifacts/comparison/model_comparison.json"),Path("artifacts/email_ml/metrics.json")]
    for path in candidates:
        if path.exists():
            try:return json.loads(path.read_text())
            except Exception:continue
    return {"available":False,"note":"Train models first. The legacy SMS baseline is not an email-security benchmark."}

@app.post("/auth/register")
def register(payload: AuthRequest,db: Session=Depends(get_db)):
    secret=os.getenv("AUTH_SECRET","")
    if len(secret.encode())<32 or secret.lower().startswith(("replace-with","change-me")):raise HTTPException(503,"Configure a strong AUTH_SECRET of at least 32 random bytes before registration.")
    try:
        user=crud.create_user(db,payload.email,payload.password); token=create_token(str(user.id),user.role)
        return {"access_token":token,"token_type":"bearer","user":{"id":user.id,"email":user.email,"role":user.role}}
    except RuntimeError as exc:raise HTTPException(503,str(exc))
    except ValueError as exc:raise HTTPException(400,str(exc))

@app.post("/auth/login")
def login(payload: AuthRequest,db: Session=Depends(get_db)):
    user=crud.authenticate(db,payload.email,payload.password)
    if not user:raise HTTPException(401,"Invalid email or password.")
    try:token=create_token(str(user.id),user.role)
    except RuntimeError as exc:raise HTTPException(503,str(exc))
    return {"access_token":token,"token_type":"bearer","user":{"id":user.id,"email":user.email,"role":user.role}}

@app.get("/me")
def me(user=Depends(require_user)):
    return {"id":user.id,"email":user.email,"role":user.role}

async def _run_analysis(req: AnalyzeRequest,attachment_reports: list[dict]|None=None,trusted_authentication: dict|None=None):
    text=f"{req.subject}\n{req.body}"
    ml=predictor.predict_email(req.subject,req.body,req.sender,req.reply_to,req.urls,req.headers,attachment_reports)
    dl=dl_predictor.predict(text) if dl_predictor else {"available":False,"predictions":{}}
    external_url_results=[]
    if req.external_url_reputation:
        from emailguardian.services.threat_feeds import check_url_reputation
        extracted=list(dict.fromkeys((req.urls or [])+extract_urls(text)))[:5]
        for url in extracted:
            from emailguardian.security.url_validation import validate_external_url

            valid, reason = validate_external_url(url, resolve_dns=True)

            if valid:
                reputation = await check_url_reputation(url.strip())
                external_url_results.append({
                    "url": url,
                    "reputation": reputation
                })
            else:
                external_url_results.append({
                    "url": url,
                    "reputation": {
                        "results": [],
                        "note": (
                            "URL not submitted because it did not pass "
                            f"public URL validation: {reason}."
                        )
                    }
                })
    result=assess_email(req.subject,req.body,req.sender,req.reply_to,req.urls,req.headers,{"ml":ml,"dl":dl},attachment_reports,trusted_authentication,external_url_results)
    result["xai"]=predictor.explain_email(req.subject,req.body,req.sender,req.reply_to,req.urls,req.headers,attachment_reports) if predictor.available else {"available":False,"method":"no_model"}
    result["ai_explanation"]=explain_findings(result)
    result["components"]["extracted_urls"]=extract_urls(text)
    return result

async def _analyze_and_save(req: AnalyzeRequest,user,db: Session,attachment_reports: list[dict]|None=None,trusted_authentication: dict|None=None):
    result=await _run_analysis(req,attachment_reports,trusted_authentication)
    if user:
        try: row=crud.save_scan(db,req.subject,result,user.id); result["scan_id"]=row.id
        except Exception: db.rollback()
    return result

@app.post("/emails/analyze")
async def analyze(req: AnalyzeRequest,user=Depends(current_user),db: Session=Depends(get_db)):
    if req.external_url_reputation and not user:raise HTTPException(401,"Sign in before sharing extracted URLs with external reputation providers.")
    return await _analyze_and_save(req,user,db)

def _parse_eml(raw: bytes,name: str):
    msg=BytesParser(policy=policy.default).parsebytes(raw);body=""
    part=msg.get_body(preferencelist=("plain","html")) if msg.is_multipart() else msg
    if part and part.get_content_type()=="text/plain":body=str(part.get_content())
    elif part and part.get_content_type()=="text/html":
        from emailguardian.text import clean_email_text
        body=clean_email_text(str(part.get_content()))
    if not body:body=raw.decode("utf-8","replace") if name.endswith(".txt") else ""
    headers={}
    for key,value in msg.items():headers[key]=headers.get(key,"")+"\n"+str(value)
    attachment_reports=[];qr_results=[];extracted_qr=[]
    for part in msg.walk():
        filename=part.get_filename()
        if filename:
            payload=part.get_payload(decode=True) or b""
            report=inspect_attachment(str(filename),payload);attachment_reports.append(report)
            if part.get_content_type().startswith("image/") and payload:
                try:
                    from emailguardian.intelligence.qr import extract_qr_urls
                    qr=extract_qr_urls(payload);qr_results.append({"filename":filename,**qr});extracted_qr.extend(qr.get("urls",[]))
                except Exception:pass
    req=AnalyzeRequest(subject=str(msg.get("Subject","")),body=body or "[No plain-text body extracted]",sender=str(msg.get("From","")),reply_to=str(msg.get("Reply-To","")) or None,headers=headers,urls=extracted_qr)
    return req,attachment_reports,qr_results

@app.post("/emails/upload")
async def analyze_eml(file: UploadFile=File(...),external_url_reputation: bool=Form(False),user=Depends(current_user),db: Session=Depends(get_db)):
    name=(file.filename or "").lower()
    if not (name.endswith(".eml") or name.endswith(".txt")):raise HTTPException(400,"Upload an .eml or .txt file.")
    email_limit=int(os.getenv("MAX_EMAIL_UPLOAD_BYTES","5000000"));raw=await file.read(email_limit+1)
    if not raw or len(raw)>email_limit:raise HTTPException(413,"File is empty or exceeds the configured email upload limit.")
    if external_url_reputation and not user:raise HTTPException(401,"Sign in before sharing extracted URLs with external reputation providers.")
    try:
        req,attachment_reports,qr_results=_parse_eml(raw,name)
        req.external_url_reputation=external_url_reputation
        result=await _analyze_and_save(req,user,db,attachment_reports)
        if qr_results:result["components"]["qr_analysis"]=qr_results
        return result
    except HTTPException:raise
    except Exception as exc:raise HTTPException(400,f"Could not parse email safely: {type(exc).__name__}")

@app.post("/emails/analyze-verified")
async def analyze_verified_eml(file: UploadFile=File(...),client_ip: str=Form(...),mail_from: str=Form(...),helo: str=Form(...),mta_token: str|None=Header(default=None,alias="X-MTA-Auth-Token"),user=Depends(require_admin),db: Session=Depends(get_db)):
    if os.getenv("ENABLE_MTA_AUTH_CHECKS","false").lower()!="true":raise HTTPException(403,"Trusted-MTA authentication checks are disabled by default.")
    secret=os.getenv("MTA_SHARED_SECRET","")
    if len(secret.encode())<32 or not mta_token or not hmac.compare_digest(secret,mta_token):raise HTTPException(403,"A trusted MTA service token of at least 32 random bytes is required.")
    import ipaddress
    try:ipaddress.ip_address(client_ip)
    except ValueError:raise HTTPException(400,"client_ip must be the actual SMTP peer IP address.")
    if not mail_from or not helo:raise HTTPException(400,"Original SMTP MAIL FROM and HELO values are required.")
    if not (file.filename or "").lower().endswith(".eml"):raise HTTPException(400,"Trusted-MTA verification requires the original .eml file.")
    email_limit=int(os.getenv("MAX_EMAIL_UPLOAD_BYTES","5000000"));raw=await file.read(email_limit+1)
    if not raw or len(raw)>email_limit:raise HTTPException(413,"File is empty or exceeds the configured email upload limit.")
    try:
        req,attachment_reports,qr_results=_parse_eml(raw,".eml")
        from emailguardian.intelligence.authentication import verify_message_authentication
        verified=verify_message_authentication(raw,{"client_ip":client_ip,"mail_from":mail_from,"helo":helo})
        result=await _analyze_and_save(req,user,db,attachment_reports,verified)
        if qr_results:result["components"]["qr_analysis"]=qr_results
        return result
    except HTTPException:raise
    except Exception as exc:raise HTTPException(400,f"Could not verify email safely: {type(exc).__name__}")

@app.post("/emails/batch")
def batch(payload: BatchRequest,user=Depends(require_user)):
    max_emails=int(os.getenv("MAX_BATCH_EMAILS","500"))
    if len(payload.records)>max_emails:raise HTTPException(413,f"Batch exceeds configured maximum of {max_emails} emails.")
    try:
        from emailguardian.workers.tasks import analyze_email_batch
        task=analyze_email_batch.delay(payload.records)
        from emailguardian.db.models import ProcessingJob
        from emailguardian.db.session import SessionLocal
        db=SessionLocal()
        try:db.add(ProcessingJob(celery_task_id=task.id,user_id=user.id,status="queued")); db.commit()
        finally:db.close()
        return {"job_id":task.id,"status":"queued","count":len(payload.records)}
    except Exception as exc:raise HTTPException(503,"Background queue is unavailable. Configure Redis and Celery worker.")

@app.get("/jobs/{job_id}")
def job_status(job_id: str,user=Depends(require_user),db: Session=Depends(get_db)):
    try:
        from celery.result import AsyncResult
        from emailguardian.workers.celery_app import app as celery_app
        from emailguardian.db.models import ProcessingJob
        row=db.query(ProcessingJob).filter_by(celery_task_id=job_id,user_id=user.id).first()
        if not row:raise HTTPException(404,"Job not found.")
        task=AsyncResult(job_id,app=celery_app)
        row.status=task.status.lower(); db.commit()
        return {"job_id":job_id,"status":task.status,"result":task.result if task.ready() and task.successful() else None,"progress":task.info if task.state=="PROGRESS" else None}
    except HTTPException:raise
    except Exception as exc:raise HTTPException(503,"Job queue is unavailable.")

@app.post("/emails/batch/upload")
async def batch_upload(file: UploadFile=File(...),user=Depends(require_user),db: Session=Depends(get_db)):
    import tempfile,mailbox,csv
    name=(file.filename or "").lower();batch_limit=int(os.getenv("MAX_BATCH_UPLOAD_BYTES","25000000"));raw=await file.read(batch_limit+1)
    if not raw or len(raw)>batch_limit:raise HTTPException(413,"Batch file is empty or exceeds the configured batch upload limit.")
    max_emails=int(os.getenv("MAX_BATCH_EMAILS","500"));records=[];exceeded_limit=False
    if max_emails<1:raise HTTPException(500,"MAX_BATCH_EMAILS must be positive.")
    try:
        if name.endswith(".mbox"):
            with tempfile.NamedTemporaryFile(suffix=".mbox") as tmp:
                tmp.write(raw);tmp.flush()
                for msg in mailbox.mbox(tmp.name):
                    if len(records)>=max_emails:exceeded_limit=True;break
                    from email.parser import BytesParser
                    em=BytesParser(policy=policy.default).parsebytes(msg.as_bytes())
                    part=em.get_body(preferencelist=("plain","html")) if em.is_multipart() else em
                    if part and part.get_content_type()=="text/plain":body=str(part.get_content())
                    elif part and part.get_content_type()=="text/html":
                        from emailguardian.text import clean_email_text
                        body=clean_email_text(str(part.get_content()))
                    else:body=""
                    records.append({"subject":str(em.get("Subject","")),"body":body,"sender":str(em.get("From","")),"reply_to":str(em.get("Reply-To","")),"headers":{k:"\n".join(str(v) for v in em.get_all(k,[])) for k in {x for x,y in em.items()}}})
        elif name.endswith(".csv"):
            rows=csv.DictReader(io.StringIO(raw.decode("utf-8-sig","replace")))
            for row in rows:
                if len(records)>=max_emails:exceeded_limit=True;break
                body=row.get("body") or row.get("Message") or row.get("Email Text") or row.get("text") or row.get("message") or ""
                records.append({"subject":row.get("subject") or row.get("Subject") or "","body":body,"sender":row.get("sender") or row.get("From") or "","reply_to":row.get("reply_to") or ""})
        else:raise HTTPException(400,"Only .mbox and .csv batch files are supported.")
        if exceeded_limit:raise HTTPException(413,f"Batch file contains more than the configured maximum of {max_emails} emails; no job was queued.")
        if not records:raise HTTPException(400,"No analyzable email records found.")
        from emailguardian.workers.tasks import analyze_email_batch
        task=analyze_email_batch.delay(records)
        from emailguardian.db.models import ProcessingJob
        db.add(ProcessingJob(celery_task_id=task.id,user_id=user.id,status="queued"));db.commit()
        return {"job_id":task.id,"status":"queued","count":len(records),"note":"Batch messages are parsed as plain text; attachments are not extracted or executed."}
    except HTTPException:raise
    except Exception as exc:raise HTTPException(400,f"Could not parse batch file: {type(exc).__name__}")

@app.post("/emails/authentication")
async def email_authentication(file: UploadFile=File(...),client_ip: str=Form(default=""),mail_from: str=Form(default=""),helo: str=Form(default=""),mta_token: str|None=Header(default=None,alias="X-MTA-Auth-Token"),user=Depends(require_admin)):
    if os.getenv("ENABLE_MTA_AUTH_CHECKS","false").lower()!="true":raise HTTPException(403,"Trusted-MTA authentication checks are disabled by default.")
    import hmac
    mta_secret=os.getenv("MTA_SHARED_SECRET","")
    if len(mta_secret.encode())<32 or not mta_token or not hmac.compare_digest(mta_secret,mta_token):raise HTTPException(403,"A trusted MTA service token of at least 32 random bytes is required.")
    if not (client_ip and mail_from and helo):raise HTTPException(400,"Trusted MTA client_ip, mail_from and helo are required.")
    import ipaddress
    try:ipaddress.ip_address(client_ip)
    except ValueError:raise HTTPException(400,"client_ip must be the actual SMTP peer IP address.")
    if not (file.filename or "").lower().endswith(".eml"):raise HTTPException(400,"Trusted-MTA verification requires the original .eml file.")
    email_limit=int(os.getenv("MAX_EMAIL_UPLOAD_BYTES","5000000")); raw=await file.read(email_limit+1)
    if not raw or len(raw)>email_limit:raise HTTPException(413,"Email is empty or exceeds the configured email upload limit.")
    from emailguardian.intelligence.authentication import verify_message_authentication
    return verify_message_authentication(raw,{"client_ip":client_ip,"mail_from":mail_from,"helo":helo})

@app.post("/urls/analyze")
def url_analyze(payload: dict):
    from emailguardian.intelligence.url import analyze_url
    url=payload.get("url")
    if not isinstance(url,str) or len(url)>2048:raise HTTPException(400,"Provide a URL under 2048 characters.")
    return analyze_url(url)

@app.post("/urls/reputation")
async def url_reputation(payload: dict,user=Depends(require_user)):
    if payload.get("confirm_external_submission") is not True:raise HTTPException(400,"Explicit consent is required before sharing this URL with reputation providers.")
    url=payload.get("url")
    if not isinstance(url,str) or len(url)>2048:raise HTTPException(400,"Provide a URL under 2048 characters.")
    from emailguardian.security.url_validation import validate_external_url
    valid,reason=validate_external_url(url, resolve_dns=True)
    if not valid:raise HTTPException(400,reason)
    from emailguardian.services.threat_feeds import check_url_reputation
    return await check_url_reputation(url)

@app.post("/urls/sandbox-submit")
async def url_sandbox_submit(payload: dict,user=Depends(require_user)):
    url=payload.get("url"); confirm=payload.get("confirm_external_submission") is True
    if not isinstance(url,str) or len(url)>2048:raise HTTPException(400,"Provide a URL under 2048 characters.")
    if not confirm:raise HTTPException(400,"Set confirm_external_submission=true to explicitly send this URL to the third-party sandbox.")
    from emailguardian.security.url_validation import validate_external_url
    valid,reason=validate_external_url(url, resolve_dns=True)
    if not valid:raise HTTPException(400,reason)
    visibility=payload.get("visibility","private")
    if visibility!="private":raise HTTPException(400,"EmailGuardian defaults to private sandbox visibility; use private for this integration.")
    from emailguardian.services.threat_feeds import submit_urlscan
    return await submit_urlscan(url,visibility)

@app.get("/urls/sandbox-result/{scan_id}")
async def url_sandbox_result(scan_id: str,user=Depends(require_user)):
    from emailguardian.services.threat_feeds import get_urlscan_result
    return await get_urlscan_result(scan_id)

@app.post("/domains/policy")
def domain_policy(payload: dict,user=Depends(require_user)):
    domain=payload.get("domain")
    if not isinstance(domain,str) or len(domain)>253:raise HTTPException(400,"Provide a valid domain.")
    from emailguardian.intelligence.dns_policy import inspect_domain_policy
    return inspect_domain_policy(domain)

@app.post("/attachments/analyze")
async def attachment_analyze(file: UploadFile=File(...),user=Depends(require_user)):
    attachment_limit=int(os.getenv("MAX_ATTACHMENT_BYTES","20000000")); raw=await file.read(attachment_limit+1)
    if not raw or len(raw)>attachment_limit:raise HTTPException(413,"Attachment is empty or exceeds the configured attachment limit.")
    return inspect_attachment(file.filename or "attachment.bin",raw)

@app.post("/ai/explain")
async def ai_explain(payload: AIExplainRequest,user=Depends(require_user)):
    from emailguardian.services.llm import explain_with_llm
    import re
    def redact(value):
        value=re.sub(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}","[redacted-email]",value)
        return re.sub(r"https?://\S+","[redacted-url]",value)
    safe=payload.model_dump()
    safe["evidence"]=[{k:redact(v) for k,v in item.items()} for item in safe["evidence"]]
    safe["recommendations"]=[redact(x) for x in safe["recommendations"]]
    if len(json.dumps(safe))>25000:raise HTTPException(400,"Evidence payload is too large.")
    return await explain_with_llm(safe)


@app.post("/explain/ml")
def explain_ml(payload: dict,user=Depends(require_user)):
    text=payload.get("text")
    if not isinstance(text,str) or not text.strip() or len(text)>200000:raise HTTPException(400,"Provide email text under 200,000 characters.")
    method=payload.get("method","linear")
    if not predictor.available or predictor.pipeline is None:raise HTTPException(503,"A compatible trained pipeline is required for this explanation.")
    from emailguardian.xai import explain_linear_pipeline,explain_with_shap,explain_with_lime
    model=predictor.pipeline
    if hasattr(model,"calibrated_classifiers_") and model.calibrated_classifiers_:model=getattr(model.calibrated_classifiers_[0],"estimator",model)
    feature_builder=lambda value:predictor._features(body=value).iloc[0].to_dict()
    if method=="shap":return explain_with_shap(predictor.pipeline,text,feature_builder)
    if method=="lime":return explain_with_lime(predictor.pipeline,text,feature_builder)
    return explain_linear_pipeline(model,predictor._features(body=text))

@app.post("/feedback")
def feedback(payload: FeedbackRequest,user=Depends(require_user),db: Session=Depends(get_db)):
    try:
        row=crud.save_feedback(db,payload.label,payload.comment,payload.scan_id,user.id)
        return {"accepted":True,"feedback_id":row.id,"status":"queued_for_human_review","auto_retraining":False}
    except Exception as exc:db.rollback();raise HTTPException(400,"Could not store feedback.")

@app.get("/history")
def history(user=Depends(require_user),db: Session=Depends(get_db),limit: int=Query(default=50,ge=1,le=200)):
    from emailguardian.db.models import Scan
    rows=db.query(Scan).filter_by(user_id=user.id).order_by(Scan.id.desc()).limit(limit).all()
    return [{"id":r.id,"subject":r.subject,"created_at":r.created_at.isoformat() if r.created_at else None,"result":r.result_json} for r in rows]


@app.delete("/history/{scan_id}")
def delete_scan(scan_id: int,user=Depends(require_user),db: Session=Depends(get_db)):
    from emailguardian.db.models import Scan,Feedback
    row=db.query(Scan).filter_by(id=scan_id,user_id=user.id).first()
    if not row:raise HTTPException(404,"Scan not found.")
    db.query(Feedback).filter_by(scan_id=row.id,user_id=user.id).delete(synchronize_session=False)
    db.delete(row);db.commit()
    return {"deleted":True,"scan_id":scan_id}

@app.delete("/account")
def delete_account(user=Depends(require_user),db: Session=Depends(get_db)):
    from emailguardian.db.models import User,Scan,Feedback,ProcessingJob
    db.query(Feedback).filter_by(user_id=user.id).delete(synchronize_session=False)
    db.query(Scan).filter_by(user_id=user.id).delete(synchronize_session=False)
    db.query(ProcessingJob).filter_by(user_id=user.id).delete(synchronize_session=False)
    db.query(User).filter_by(id=user.id).delete(synchronize_session=False);db.commit()
    return {"deleted":True,"note":"Associated account records were deleted. External provider submissions and backups may have separate retention terms."}

@app.get("/reports/{scan_id}")
def report(scan_id: int,format: str=Query(default="json",pattern="^(json|csv)$"),user=Depends(require_user),db: Session=Depends(get_db)):
    from emailguardian.db.models import Scan
    row=db.query(Scan).filter_by(id=scan_id,user_id=user.id).first()
    if not row:raise HTTPException(404,"Report not found.")
    if format=="csv":
        result=row.result_json or {}; output=io.StringIO(); writer=csv.writer(output)
        writer.writerow(["scan_id","subject","classification","risk_score","risk_level","uncertainty","evidence_category","indicator","severity","detail"])
        evidence=result.get("evidence",[]) or [None]
        def safe_cell(value):
            if isinstance(value,str) and value.lstrip(" \t\r\n").startswith(("=","+","-","@")):return "'"+value
            return value
        for item in evidence:
            writer.writerow([safe_cell(x) for x in [row.id,row.subject,result.get("classification"),result.get("risk_score"),result.get("risk_level"),result.get("uncertainty"),item.get("category") if item else "",item.get("indicator") if item else "",item.get("severity") if item else "",item.get("detail") if item else ""]])
        return StreamingResponse(iter([output.getvalue()]),media_type="text/csv",headers={"Content-Disposition":f'attachment; filename="emailguardian-report-{scan_id}.csv"'})
    content=json.dumps({"scan_id":row.id,"subject":row.subject,"result":row.result_json},indent=2)
    return StreamingResponse(io.BytesIO(content.encode()),media_type="application/json",headers={"Content-Disposition":f'attachment; filename="emailguardian-report-{scan_id}.json"'})

@app.post("/attachments/qr")
async def qr_analyze(file: UploadFile=File(...),user=Depends(require_user)):
    image_limit=int(os.getenv("MAX_QR_IMAGE_BYTES","10000000")); raw=await file.read(image_limit+1)
    if not raw or len(raw)>image_limit:raise HTTPException(413,"Image is empty or exceeds the configured QR image limit.")
    from emailguardian.intelligence.qr import extract_qr_urls
    return extract_qr_urls(raw)

@app.post("/attachments/reputation")
async def attachment_reputation(payload: dict,user=Depends(require_user)):
    if payload.get("confirm_external_submission") is not True:raise HTTPException(400,"Explicit consent is required for external hash lookup.")
    sha=str(payload.get("sha256", ""))
    if len(sha)!=64 or any(c not in "0123456789abcdefABCDEF" for c in sha):raise HTTPException(400,"A valid SHA-256 hash is required.")
    from emailguardian.services.threat_feeds import check_file_hash
    return await check_file_hash(sha)

@app.post("/behavior/analyze")
def behavior_analyze(payload: BehaviorRequest,user=Depends(require_user)):
    from emailguardian.intelligence.behavior import fit_and_score
    return fit_and_score(payload.records)


@app.get("/feedback")
def my_feedback(user=Depends(require_user),db: Session=Depends(get_db),limit: int=Query(default=100,ge=1,le=500)):
    from emailguardian.db.models import Feedback
    rows=db.query(Feedback).filter_by(user_id=user.id).order_by(Feedback.id.desc()).limit(limit).all()
    return [{"id":r.id,"scan_id":r.scan_id,"label":r.label,"comment":r.comment,"status":r.status,"created_at":r.created_at.isoformat() if r.created_at else None} for r in rows]

@app.get("/admin/feedback")
def admin_feedback(user=Depends(require_admin),db: Session=Depends(get_db),limit: int=Query(default=100,ge=1,le=500)):
    from emailguardian.db.models import Feedback
    rows=db.query(Feedback).order_by(Feedback.id.desc()).limit(limit).all()
    return [{"id":r.id,"scan_id":r.scan_id,"label":r.label,"comment":r.comment,"status":r.status,"created_at":r.created_at.isoformat() if r.created_at else None} for r in rows]

@app.post("/admin/feedback/{feedback_id}/review")
def review_feedback(feedback_id: int,payload: dict,user=Depends(require_admin),db: Session=Depends(get_db)):
    from emailguardian.db.models import Feedback
    status=payload.get("status")
    if status not in {"approved_for_dataset","rejected","needs_followup"}:raise HTTPException(400,"Invalid review status.")
    row=db.query(Feedback).filter_by(id=feedback_id).first()
    if not row:raise HTTPException(404,"Feedback not found.")
    row.status=status; db.commit()
    return {"feedback_id":row.id,"status":row.status,"note":"Approval records human review only; retraining and model promotion remain separate steps."}


@app.get("/admin/learning/candidates")
def active_learning_candidates(user=Depends(require_admin),db: Session=Depends(get_db),limit: int=Query(default=50,ge=1,le=200)):
    from emailguardian.db.models import Scan
    from emailguardian.learning import select_candidates
    rows=db.query(Scan).order_by(Scan.id.desc()).limit(1000).all()
    return select_candidates(rows,limit)

@app.get("/admin/models/registry")
def model_registry_status(user=Depends(require_admin)):
    from emailguardian.model_registry import status
    return status()

@app.post("/admin/models/register")
def model_registry_register(payload: dict,user=Depends(require_admin)):
    from emailguardian.model_registry import register
    artifact=Path(str(payload.get("artifact",""))).resolve()
    root=Path("artifacts").resolve()
    if root not in artifact.parents:raise HTTPException(400,"Artifact must be inside the artifacts directory.")
    try:return register(str(payload.get("name","email-threat-ml")),str(artifact),payload.get("metrics_file"))
    except Exception as exc:raise HTTPException(400,f"Could not register model: {type(exc).__name__}")

@app.post("/admin/models/promote")
def model_registry_promote(payload: dict,user=Depends(require_admin)):
    from emailguardian.model_registry import promote
    try:
        result=promote(str(payload.get("name","email-threat-ml")),str(payload.get("version","")),user.email)
        if str(payload.get("name","email-threat-ml"))=="email-threat-ml":
            registry=__import__('emailguardian.model_registry',fromlist=['status']).status()
            active=registry["active"].get("email-threat-ml")
            row=next(x for x in registry["models"]["email-threat-ml"] if x["version"]==active)
            predictor.__init__(model_path=row["artifact"],label_mode="email_malicious_0")
        return result
    except Exception as exc:raise HTTPException(400,str(exc))

@app.post("/admin/drift")
def drift_monitor(payload: dict,user=Depends(require_admin)):
    from emailguardian.monitoring.drift import drift_report
    if not isinstance(payload.get("reference"),dict) or not isinstance(payload.get("current"),dict):raise HTTPException(400,"Provide reference and current numeric feature distributions.")
    return drift_report(payload["reference"],payload["current"])

@app.post("/campaigns/cluster")
def campaign_cluster(payload: BatchRequest,user=Depends(require_user)):
    if len(payload.records)>500:raise HTTPException(413,"Campaign clustering is limited to 500 emails per request.")
    from emailguardian.intelligence.campaigns import cluster_messages
    try:return cluster_messages(payload.records)
    except ValueError as exc:raise HTTPException(400,str(exc))
