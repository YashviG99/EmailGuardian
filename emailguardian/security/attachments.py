"""Safe static attachment inspection. Never extracts or executes uploaded content."""
from __future__ import annotations
import hashlib
from pathlib import Path

MAGIC = {
    "pdf": (b"%PDF-",), "png": (b"\x89PNG\r\n\x1a\n",),
    "jpeg": (b"\xff\xd8\xff",), "gif": (b"GIF87a", b"GIF89a"),
    "zip": (b"PK\x03\x04", b"PK\x05\x06"), "ole": (b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1",),
    "gzip": (b"\x1f\x8b",), "elf": (b"\x7fELF",),
}
DANGEROUS_EXTENSIONS = {".exe", ".dll", ".scr", ".js", ".jse", ".vbs", ".vbe", ".ps1", ".bat", ".cmd", ".hta", ".iso", ".img", ".lnk", ".jar", ".msi", ".com"}

def inspect_attachment(filename: str, content: bytes, max_bytes: int = 20_000_000) -> dict:
    if len(content) > max_bytes:
        return {"filename": Path(filename).name, "size": len(content), "error": "size_limit_exceeded", "risk": "high"}
    ext = Path(filename).suffix.lower()
    detected = next((kind for kind, signatures in MAGIC.items() if any(content.startswith(s) for s in signatures)), "unknown")
    mismatch = (ext == ".pdf" and detected != "pdf") or (ext in {".png", ".jpg", ".jpeg"} and detected not in {"png", "jpeg"}) or (ext == ".zip" and detected != "zip")
    findings = []
    if ext in DANGEROUS_EXTENSIONS: findings.append("potentially_executable_extension")
    if mismatch: findings.append("extension_signature_mismatch")
    if detected in {"elf", "ole"}: findings.append("executable_or_macro_capable_container")
    return {"filename": Path(filename).name, "size": len(content), "sha256": hashlib.sha256(content).hexdigest(),
            "extension": ext, "detected_type": detected, "findings": findings,
            "risk": "high" if findings else "unknown" if detected == "unknown" else "no_static_indicator" ,
            "disclaimer": "Static triage only; file was not opened, extracted, or executed."}
