"""Filesystem model registry with explicit human approval and rollback."""
from pathlib import Path
import hashlib,json,datetime,shutil
REGISTRY=Path("artifacts/registry/registry.json")
def _load():
 REGISTRY.parent.mkdir(parents=True,exist_ok=True)
 return json.loads(REGISTRY.read_text()) if REGISTRY.exists() else {"models":{},"active":{}}
def register(name: str,artifact: str,metrics_file: str|None=None)->dict:
 p=Path(artifact)
 if not p.exists() or not p.is_file():raise FileNotFoundError(artifact)
 sha=hashlib.sha256(p.read_bytes()).hexdigest(); data=_load(); versions=data["models"].setdefault(name,[]); version=f"v{len(versions)+1}"
 metrics=json.loads(Path(metrics_file).read_text()) if metrics_file and Path(metrics_file).exists() else {}
 row={"version":version,"artifact":str(p),"sha256":sha,"metrics":metrics,"status":"candidate","created_at":datetime.datetime.now(datetime.timezone.utc).isoformat()}
 versions.append(row); REGISTRY.write_text(json.dumps(data,indent=2)); return row
def promote(name: str,version: str,approved_by: str)->dict:
 if not approved_by.strip():raise ValueError("Human approver identity is required.")
 data=_load(); rows=data["models"].get(name,[]); row=next((x for x in rows if x["version"]==version),None)
 if not row:raise ValueError("Model version not found.")
 if not Path(row["artifact"]).exists() or hashlib.sha256(Path(row["artifact"]).read_bytes()).hexdigest()!=row["sha256"]:raise ValueError("Artifact missing or checksum mismatch.")
 previous=data["active"].get(name); row["status"]="approved"; row["approved_by"]=approved_by; row["approved_at"]=datetime.datetime.now(datetime.timezone.utc).isoformat()
 if previous:
  for x in rows:
   if x["version"]==previous:x["status"]="previously_active"
 data["active"][name]=version; REGISTRY.write_text(json.dumps(data,indent=2)); return {"active":version,"previous":previous,"approved_by":approved_by}
def rollback(name: str,version: str,approved_by: str)->dict:
 return promote(name,version,approved_by)
def status()->dict:return _load()
