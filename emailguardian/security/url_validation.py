from urllib.parse import urlsplit
import ipaddress
import socket

def validate_external_url(url: str, *, resolve_dns: bool = False)->tuple[bool,str]:
    try:parts=urlsplit(url.strip())
    except Exception:return False,"invalid_url"
    if parts.scheme.lower() not in {"http","https"}:return False,"only_http_https_supported"
    if not parts.hostname:return False,"hostname_missing"
    if parts.username or parts.password:return False,"embedded_credentials_not_allowed"
    host=parts.hostname.lower().rstrip(".")
    if host in {"localhost","metadata.google.internal"} or host.endswith((".localhost",".local",".internal",".test",".invalid")):
        return False,"non_public_hostname_not_allowed_for_external_lookup"
    try:
        ip=ipaddress.ip_address(host)
        if not ip.is_global:return False,"non_public_ip_not_allowed_for_external_lookup"
    except ValueError:
        if not resolve_dns:
            return True, "ok"
        # Syntactically public hostnames can still resolve to private,
        # loopback, link-local, or documentation ranges. Check every address
        # before a provider request to reduce DNS-rebinding/SSRF exposure.
        try:
            addresses = socket.getaddrinfo(host, parts.port or (443 if parts.scheme.lower() == "https" else 80), type=socket.SOCK_STREAM)
        except (OSError, ValueError):
            return False, "hostname_did_not_resolve"
        for address in addresses:
            resolved = address[4][0]
            try:
                if not ipaddress.ip_address(resolved).is_global:
                    return False, "hostname_resolves_to_non_public_ip"
            except ValueError:
                return False, "hostname_resolution_invalid"
    return True,"ok"
