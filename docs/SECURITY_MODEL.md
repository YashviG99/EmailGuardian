# Security and privacy model

## Trust boundaries

- Email body, subject, sender display name, URLs, attachments and user-provided headers are untrusted input.
- The LLM is called only after an explicit user action. The API accepts a strict structured-evidence schema, rejects raw body fields, redacts email addresses and URLs, and gives the LLM no tool execution. It must not follow instructions contained in evidence strings.
- The API never opens email URLs directly. Optional urlscan.io submission is explicit opt-in and sends the URL to an external browser-sandbox provider.
- Attachments are inspected statically (signature, extension, hash). They are never executed or extracted.
- SPF/DKIM/DMARC results supplied in message headers are not independently trusted. SPF needs original SMTP client IP, MAIL FROM and HELO from a trusted MTA; DKIM verification needs original signed MIME bytes and DNS; DMARC alignment depends on verified SPF/DKIM and the From domain.

## Authentication and authorization

- Passwords are stored as scrypt hashes; plaintext passwords are not persisted.
- Bearer tokens are HMAC-signed and expire after one hour by default.
- Set `AUTH_SECRET` to a strong random value. Do not use the example placeholder.
- Admin role is bootstrapped from `ADMIN_EMAIL` and `ADMIN_PASSWORD` on API startup if the account does not exist. Use a strong password and protect the environment file.
- History, reports, feedback and batch jobs are scoped to the authenticated user. Admin routes require role `admin`. Users can delete individual scans or their account; schedule `scripts/cleanup_retention.py` for the configured retention period.
- The API checks `Content-Length` against `MAX_REQUEST_BYTES`; reverse-proxy/gateway body limits are also required (especially for chunked requests). The in-memory API throttle is a development safety net only. Use a reverse proxy/API gateway/WAF for distributed production rate limiting.

## Uploads

- `.eml` and `.txt` single-email uploads are limited to 5 MB.
- Attachment static inspection is limited to 20 MB.
- MBOX/CSV batch uploads are limited to 25 MB and capped at `MAX_BATCH_EMAILS` (500 by default). QR image uploads are capped at 10 MB and decoded only after pixel-dimension checks.
- Files are parsed in memory or temporary files; attachments are not saved as executable files. Batch task payloads temporarily contain raw email content in Redis until acknowledged; secure Redis as sensitive data storage and review retry/persistence/retention settings.
- Production should enforce stricter tenant quotas, content-type validation, malware scanning in an isolated service, and secure temporary-file deletion.

## Third-party data sharing

- VirusTotal, URLhaus and Google Web Risk/Safe Browsing receive the URL submitted for reputation checks. Google Safe Browsing v4 is documented for non-commercial use; use Web Risk for commercial applications. URLhaus Community API is subject to fair-use terms; commercial use may require a paid subscription.
- urlscan.io receives the URL only after explicit opt-in; private visibility is the default, but private does not mean no provider processing.
- The LLM receives redacted, schema-validated structured findings only after the user selects “Generate AI explanation”; raw message body is not accepted by that endpoint. Batch analysis is different: raw batch email content is temporarily sent through the Redis broker and must be protected accordingly. Review provider retention/processing terms before enabling.
- Never include real API keys in source control or frontend bundles.

## Production controls still required

- HTTPS/TLS and secure cookies if cookie auth is added.
- Secret manager, key rotation and least privilege.
- Strict CORS with exact production origins.
- WAF/gateway rate limits, request size controls and abuse monitoring.
- Database backups, restore tests, retention and deletion workflows.
- Redaction of personal data from logs and reports.
- Dependency/container scanning, SAST, DAST and penetration testing.
- Tenant isolation review and report-download authorization tests.
- Incident response process and security contact.
