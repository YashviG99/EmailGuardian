"""JWT/password helpers. Configure a long random AUTH_SECRET in production."""
import os, time, hashlib, hmac, base64, json

def _b64(data: bytes) -> str: return base64.urlsafe_b64encode(data).rstrip(b"=").decode()
def hash_password(password: str) -> str:
    if len(password)<12: raise ValueError("Password must contain at least 12 characters.")
    salt=os.urandom(16); digest=hashlib.scrypt(password.encode(),salt=salt,n=2**14,r=8,p=1)
    return f"scrypt${_b64(salt)}${_b64(digest)}"
def verify_password(password: str, encoded: str) -> bool:
    try:
        algo,salt,digest=encoded.split("$"); expected=base64.urlsafe_b64decode(digest+"="*((4-len(digest)%4)%4)); actual=hashlib.scrypt(password.encode(),salt=base64.urlsafe_b64decode(salt+"="*((4-len(salt)%4)%4)),n=2**14,r=8,p=1)
        return algo=="scrypt" and hmac.compare_digest(actual,expected)
    except Exception: return False
def create_token(subject: str, role: str="user", expires_seconds: int=3600) -> str:
    secret=os.getenv("AUTH_SECRET")
    if not secret or secret=="change-me" or secret.lower().startswith("replace-with") or len(secret.encode())<32: raise RuntimeError("Set an AUTH_SECRET containing at least 32 random bytes before enabling authentication.")
    header={"alg":"HS256","typ":"JWT"}; payload={"sub":subject,"role":role,"exp":int(time.time())+expires_seconds}
    msg=f"{_b64(json.dumps(header,separators=(',',':')).encode())}.{_b64(json.dumps(payload,separators=(',',':')).encode())}"
    sig=hmac.new(secret.encode(),msg.encode(),hashlib.sha256).digest()
    return msg+"."+_b64(sig)
def decode_token(token: str) -> dict:
    secret=os.getenv("AUTH_SECRET")
    if not secret or secret=="change-me" or secret.lower().startswith("replace-with") or len(secret.encode())<32: raise ValueError("Authentication is not configured with a strong AUTH_SECRET.")
    h,p,s=token.split("."); msg=f"{h}.{p}"; expected=_b64(hmac.new(secret.encode(),msg.encode(),hashlib.sha256).digest())
    if not hmac.compare_digest(expected,s): raise ValueError("Invalid token signature.")
    payload=json.loads(base64.urlsafe_b64decode(p+"="*((4-len(p)%4)%4)))
    if int(payload.get("exp",0))<int(time.time()): raise ValueError("Token expired.")
    return payload
