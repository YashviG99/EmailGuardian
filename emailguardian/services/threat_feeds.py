"""Optional URL reputation lookups. External services receive only the submitted URL."""
from __future__ import annotations
import os, base64, time, hashlib, datetime
import httpx

_WEBRISK_CACHE={}

async def check_url_reputation(url: str) -> dict:
    results=[]
    timeout=httpx.Timeout(8.0,connect=3.0)
    vt=os.getenv("VIRUSTOTAL_API_KEY")
    if vt:
        ident=base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")
        try:
            async with httpx.AsyncClient(timeout=timeout) as c:
                r=await c.get(f"https://www.virustotal.com/api/v3/urls/{ident}",headers={"x-apikey":vt})
            if r.status_code==200:
                stats=r.json().get("data",{}).get("attributes",{}).get("last_analysis_stats",{})
                results.append({"provider":"virustotal","status":"found","stats":stats})
            else: results.append({"provider":"virustotal","status":"unavailable","http_status":r.status_code})
        except Exception as e: results.append({"provider":"virustotal","status":"error","reason":type(e).__name__})
    urlhaus=os.getenv("URLHAUS_AUTH_KEY")
    if urlhaus:
        try:
            async with httpx.AsyncClient(timeout=timeout) as c:
                r=await c.post("https://urlhaus-api.abuse.ch/v1/url/",data={"url":url},headers={"Auth-Key":urlhaus})
            if r.status_code==200:
                j=r.json(); results.append({"provider":"urlhaus","status":j.get("query_status"),"threat":j.get("threat"),"url_status":j.get("url_status")})
            else: results.append({"provider":"urlhaus","status":"unavailable","http_status":r.status_code})
        except Exception as e: results.append({"provider":"urlhaus","status":"error","reason":type(e).__name__})
    webrisk=os.getenv("GOOGLE_WEBRISK_API_KEY")
    if webrisk:
        cache_key=hashlib.sha256(url.encode()).hexdigest();cached=_WEBRISK_CACHE.get(cache_key)
        if cached and cached[0]>time.time():results.append({"provider":"google_webrisk","status":"cached_match","threat":cached[1]})
        else:
            try:
                async with httpx.AsyncClient(timeout=timeout) as c:
                    r=await c.get("https://webrisk.googleapis.com/v1/uris:search",params=[("key",webrisk),("uri",url),("threatTypes","SOCIAL_ENGINEERING"),("threatTypes","MALWARE"),("threatTypes","UNWANTED_SOFTWARE")])
                if r.status_code==200:
                    threat=r.json().get("threat") or {}
                    types=threat.get("threatTypes",[])
                    if types:
                        expiry=threat.get("expireTime")
                        try:ttl=(datetime.datetime.fromisoformat(expiry.replace("Z","+00:00")).timestamp()-time.time()) if expiry else 300
                        except Exception:ttl=300
                        if ttl>0:_WEBRISK_CACHE[cache_key]=(time.time()+ttl,types)
                    results.append({"provider":"google_webrisk","status":"match" if types else "no_match_returned","threat_types":types})
                else:results.append({"provider":"google_webrisk","status":"unavailable","http_status":r.status_code})
            except Exception as e:results.append({"provider":"google_webrisk","status":"error","reason":type(e).__name__})
    gsb=os.getenv("GOOGLE_SAFE_BROWSING_API_KEY")
    if gsb:
        payload={"client":{"clientId":"EmailGuardianAI","clientVersion":"1.0"},"threatInfo":{"threatTypes":["MALWARE","SOCIAL_ENGINEERING","UNWANTED_SOFTWARE","POTENTIALLY_HARMFUL_APPLICATION"],"platformTypes":["ANY_PLATFORM"],"threatEntryTypes":["URL"],"threatEntries":[{"url":url}]}}
        try:
            async with httpx.AsyncClient(timeout=timeout) as c:
                r=await c.post(f"https://safebrowsing.googleapis.com/v4/threatMatches:find?key={gsb}",json=payload)
            if r.status_code==200: results.append({"provider":"google_safe_browsing","status":"match" if r.json().get("matches") else "no_match_returned"})
            else: results.append({"provider":"google_safe_browsing","status":"unavailable","http_status":r.status_code})
        except Exception as e: results.append({"provider":"google_safe_browsing","status":"error","reason":type(e).__name__})
    return {"results":results,"configured":bool(vt or urlhaus or gsb or webrisk),"note":"No result or provider outage does not mean a URL is safe. URLs are submitted to configured third-party providers. URLhaus primarily tracks malware-distribution URLs; it is not a complete phishing feed. Google Safe Browsing v4 is for non-commercial use; use Web Risk for commercial applications."}

async def submit_urlscan(url: str, visibility: str="private") -> dict:
    """Submit a URL to urlscan.io's remote browser sandbox; private visibility is the default."""
    key=os.getenv("URLSCAN_API_KEY")
    if not key:return {"available":False,"reason":"URLSCAN_API_KEY is not configured."}
    if visibility not in {"private","unlisted","public"}:raise ValueError("Invalid urlscan visibility.")
    timeout=httpx.Timeout(12,connect=4)
    try:
        async with httpx.AsyncClient(timeout=timeout) as c:
            r=await c.post("https://urlscan.io/api/v1/scan",headers={"API-Key":key,"Content-Type":"application/json","User-Agent":"EmailGuardianAI/3.0"},json={"url":url,"visibility":visibility,"tags":["emailguardian-ai"]})
        if r.status_code not in (200,201):return {"available":True,"status":"submission_failed","http_status":r.status_code,"detail":r.text[:300]}
        data=r.json(); return {"available":True,"status":"submitted","scan_id":data.get("uuid"),"visibility":data.get("visibility",visibility),"result_url":data.get("result"),"note":"Remote third-party browser sandbox. Private visibility does not mean the URL is not sent to the provider."}
    except Exception as exc:return {"available":True,"status":"error","reason":type(exc).__name__}

async def get_urlscan_result(scan_id: str) -> dict:
    key=os.getenv("URLSCAN_API_KEY")
    if not key:return {"available":False,"reason":"URLSCAN_API_KEY is not configured."}
    if not scan_id or len(scan_id)>64:return {"available":False,"reason":"Invalid scan ID."}
    try:
        async with httpx.AsyncClient(timeout=httpx.Timeout(10,connect=4)) as c:
            r=await c.get(f"https://urlscan.io/api/v1/result/{scan_id}/",headers={"API-Key":key,"User-Agent":"EmailGuardianAI/3.0"})
        if r.status_code==404:return {"available":True,"status":"pending","note":"Scan is still running; retry later."}
        if r.status_code!=200:return {"available":True,"status":"unavailable","http_status":r.status_code}
        data=r.json(); verdicts=data.get("verdicts",{}).get("overall",{})
        return {"available":True,"status":"complete","scan_id":scan_id,"verdicts":verdicts,"page":data.get("page",{}),"stats":data.get("stats",{}),"result_url":f"https://urlscan.io/result/{scan_id}/"}
    except Exception as exc:return {"available":True,"status":"error","reason":type(exc).__name__}

async def check_file_hash(sha256: str)->dict:
    """Look up a SHA-256 hash only; never uploads the attachment bytes."""
    key=os.getenv("VIRUSTOTAL_API_KEY")
    if not key:return {"provider":"virustotal","status":"not_configured","note":"No file content was uploaded."}
    if len(sha256)!=64 or any(c not in "0123456789abcdefABCDEF" for c in sha256):return {"provider":"virustotal","status":"invalid_hash"}
    try:
        async with httpx.AsyncClient(timeout=12) as c:r=await c.get(f"https://www.virustotal.com/api/v3/files/{sha256.lower()}",headers={"x-apikey":key})
        if r.status_code==404:return {"provider":"virustotal","status":"no_record","note":"No reputation record found; this does not mean the file is safe."}
        if r.status_code!=200:return {"provider":"virustotal","status":"unavailable","http_status":r.status_code}
        attrs=r.json().get("data",{}).get("attributes",{});stats=attrs.get("last_analysis_stats",{})
        return {"provider":"virustotal","status":"match","sha256":sha256.lower(),"last_analysis_stats":stats,"reputation":attrs.get("reputation"),"note":"Hash-only lookup; no attachment bytes were uploaded."}
    except Exception as exc:return {"provider":"virustotal","status":"error","reason":type(exc).__name__}
