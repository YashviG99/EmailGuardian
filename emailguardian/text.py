import re
from html import unescape
from bs4 import BeautifulSoup

URL_RE = re.compile(r"https?://[^\s<>'\"\])}]+|www\.[^\s<>'\"\])}]+", re.I)

def clean_email_text(value: str) -> str:
    if not value:
        return ""
    text = BeautifulSoup(unescape(value), "html.parser").get_text(" ")
    text = re.sub(r"\s+", " ", text)
    return text.strip()

def extract_urls(value: str) -> list[str]:
    found = URL_RE.findall(value or "")
    return list(dict.fromkeys(u.rstrip(".,;:!?") for u in found))
