# EmailGuardian AI architecture

```mermaid
flowchart TD
  U[User] --> FE[React + TypeScript]
  FE --> API[FastAPI]
  API --> ML[Email ML pipeline]
  API --> DL[LSTM / BiLSTM / DistilBERT]
  API --> TI[URL / Sender / Header / Attachment / BEC / QR intelligence]
  ML --> GR[GuardianRisk-X]
  DL --> GR
  TI --> GR
  GR --> XAI[Explainability]
  GR --> LLM[Evidence-grounded LLM analyst]
  API --> DB[(PostgreSQL)]
  API --> R[(Redis)]
  R --> W[Celery batch worker]
  W --> ML
  W --> DL
  W --> TI
  W --> GR
  W --> DB
```

## Single-email investigation flow

1. The API validates an `.eml`, `.txt` or JSON request.
2. MIME parsing extracts plain-text content and headers. HTML is converted to text; links are not opened.
3. Attachment parts are inspected in memory for extension/signature mismatch and SHA-256. No file is executed or extracted.
4. QR decoding is attempted only when the optional image dependency is installed. Decoded text/URLs are analyzed structurally; not opened.
5. Text is passed to the email-trained ML pipeline and any available DL models. SMS-derived legacy artifacts are not loaded by the API.
6. URL, sender, header, BEC and content indicators are produced.
7. GuardianRisk-X fuses available normalized signals, records missing inputs, identifies ML/DL disagreement and returns evidence plus uncertainty.
8. Model attribution is calculated where supported. The LLM receives structured investigation findings only; raw email text is not sent by the default analysis flow.
9. When signed in, the subject and structured investigation result are stored. The raw email body is not stored in the scan table.

## Batch flow

1. Authenticated user uploads `.mbox`/`.csv` or posts JSON records.
2. API enforces upload and count limits and creates an owner-scoped job record.
3. Celery worker processes records and updates task progress.
4. User can poll only their own job ID.
5. The queued task payload contains raw batch email content temporarily in Redis until the worker acknowledges it. Treat Redis as sensitive storage: private networking, TLS, authentication/ACL, strict access, persistence policy and monitoring are mandatory. Celery result records expire after 24 hours by default; task payload/retry retention must also be reviewed.

## Important trust boundaries

- Email content and supplied headers are untrusted.
- No URL is fetched directly by the API. External reputation and urlscan submissions are opt-in and share the URL with those providers.
- SPF requires trusted MTA SMTP connection metadata. DKIM verification requires original signed MIME bytes. DMARC alignment is computed from verified results and the From domain. User-supplied authentication headers are observations only; `/emails/analyze-verified` fuses server-verified results into GuardianRisk-X.
- The LLM has no autonomous tools or ability to execute commands.
- Feedback does not directly retrain or promote models. Human review and separate model approval are required.
