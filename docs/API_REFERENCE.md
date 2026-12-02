# API reference

Interactive OpenAPI documentation is available at `GET /docs`. `GET /health` is liveness; `GET /ready` checks database and Redis readiness.

All authenticated routes use `Authorization: Bearer <token>`. User-owned scans, reports, feedback and batch jobs are scoped to the authenticated account. `/admin/*` requires the `admin` role.

## Authentication

- `POST /auth/register` — JSON `{ "email": "user@example.com", "password": "at-least-12-characters" }`.
- `POST /auth/login` — same request; returns bearer token and role.
- `GET /me` — current account.
- `DELETE /account` — delete account and its stored records.

Set `AUTH_SECRET` to at least 32 random bytes before registration/login.

## Email analysis

`POST /emails/analyze`

```json
{
  "subject": "Account notice",
  "body": "Please review this message",
  "sender": "sender@example.com",
  "reply_to": "reply@example.com",
  "urls": [],
  "headers": {}
}
```

`POST /emails/upload` accepts `.eml` or `.txt` multipart file. It extracts text, inspects MIME attachments statically and optionally decodes QR codes from image attachments. An `external_url_reputation` multipart field defaults to `false`; set it to `true` only with explicit user consent. It does not execute or extract attachments.

`POST /emails/batch` accepts `{ "records": [{"subject":"...","body":"...","sender":"..."}] }` and queues a Celery task. `POST /emails/batch/upload` accepts `.mbox` or `.csv` multipart file. Batch endpoints require authentication, Redis and a running worker. `MAX_BATCH_EMAILS` defaults to 500.

`GET /jobs/{job_id}` returns status/result only to the job owner.

## Intelligence endpoints

- `POST /urls/analyze` — structural URL analysis; does not fetch the URL.
- `POST /urls/reputation` — JSON `{ "url":"https://...", "confirm_external_submission":true }`; requires auth and explicit consent/provider configuration. Prefer Web Risk for commercial use; Safe Browsing v4 is non-commercial.
- `POST /urls/sandbox-submit` — requires auth and `{ "url":"https://...", "confirm_external_submission":true, "visibility":"private" }`; sends URL to urlscan.io.
- `GET /urls/sandbox-result/{scan_id}` — retrieve remote sandbox result.
- `POST /domains/policy` — DNS SPF/DMARC record presence check; does not authenticate an email.
- `POST /attachments/analyze` — multipart static attachment inspection; requires auth.
- `POST /attachments/qr` — multipart QR image extraction; requires auth and optional OpenCV + Pillow.
- `POST /attachments/reputation` — JSON `{ "sha256":"64-hex-characters", "confirm_external_submission":true }`; sends only the hash to VirusTotal, never the file bytes.
- `POST /emails/authentication` — admin + `ENABLE_MTA_AUTH_CHECKS=true` + `X-MTA-Auth-Token` + original SMTP client IP/MAIL FROM/HELO + raw EML; returns verified authentication evidence separately.
- `POST /emails/analyze-verified` — same trusted MTA requirements plus admin auth; runs the email investigation and fuses verified SPF/DKIM/DMARC outcomes into GuardianRisk-X. Only call these endpoints from a trusted receiving MTA that supplies the actual SMTP connection metadata. User-supplied `Authentication-Results`/`Received-SPF` headers alone never count as verified.
- `POST /explain/ml` — `{ "text":"...", "method":"linear|shap|lime" }`; optional SHAP/LIME dependencies.
- `POST /ai/explain` — evidence-grounded LLM explanation; requires auth and LLM key.
- `POST /campaigns/cluster` — up to 500 subject/body records; similarity grouping.
- `POST /behavior/analyze` — numeric sender activity aggregates; at least 10 rows.

## Feedback, reports and administration

- `POST /feedback` — submit `spam`, `ham`, `phishing`, `legitimate`, `review` or `bec` label and optional note/scan ID.
- `GET /feedback` — own feedback history.
- `GET /history` — own scan history.
- `DELETE /history/{scan_id}` — delete own scan and linked feedback.
- `GET /reports/{scan_id}?format=json|csv` — download own report.
- `GET /admin/feedback` — admin review queue.
- `POST /admin/feedback/{feedback_id}/review` — `approved_for_dataset`, `rejected` or `needs_followup`.
- `GET /admin/learning/candidates` — uncertain/missing-score review candidates.
- `GET /admin/models/registry` — model registry.
- `POST /admin/models/register` — register an artifact under `artifacts/` with optional metrics file.
- `POST /admin/models/promote` — explicitly promote an approved candidate; promote an older version to roll back.
- `POST /admin/drift` — compare reference/current numeric feature distributions using PSI.

## Limits

Default request/upload limits are documented in `.env.example` and `docs/SECURITY_MODEL.md`. Production deployments must enforce additional gateway/WAF limits, quotas and monitoring.
