"""Upload validation helpers; use generated random names and never trust client paths."""
from pathlib import Path
import secrets
ALLOWED_EMAIL_EXTENSIONS={".eml", ".txt"}
def validate_upload(filename: str | None, size: int, max_bytes: int=5_000_000) -> str:
    ext=Path(filename or "").suffix.lower()
    if ext not in ALLOWED_EMAIL_EXTENSIONS: raise ValueError("Only .eml and .txt files are accepted.")
    if size<=0 or size>max_bytes: raise ValueError("Upload is empty or exceeds the configured size limit.")
    return secrets.token_hex(16)+ext
