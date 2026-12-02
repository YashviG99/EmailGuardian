# EmailGuardian AI — verified implementation status

This status is based on the contents of this ZIP and checks run while assembling it. "Implemented" means code/configuration exists; it does not imply that external credentials, representative datasets, cloud resources or production validation have been supplied.

## Preserved from the original repository

- Original Streamlit app preserved as `legacy_streamlit_app.py`.
- Original `src/` ingestion, transformation, training and prediction modules preserved.
- Original notebook, dataset, model artifacts and experiment outputs preserved.
- Original label convention in the supplied transformation code: spam=0, ham=1.
- Supplied dataset: 5,572 rows, `Category` and `Message`; SMS-derived, not an email corpus.

## Implemented in this release

| Area | Implemented code | Verification / limitation |
|---|---|---|
| Email data engineering | CSV and labelled EML-folder loading; label normalization; exact and conservative same-class near-duplicate filtering; campaign-aware and time-based holdouts; MBOX converter; Zenodo downloader with checksum verification | Requires user-selected, rights-reviewed data. No raw third-party email corpus is bundled. |
| ML | Logistic Regression, Linear SVC, Naive Bayes, Decision Tree, Random Forest, Extra Trees, KNN; optional XGBoost and LightGBM; text/subject TF-IDF, sender-domain character n-grams and numeric URL/sender/content/header indicators; CV, calibration, metrics, artifact export | Training script smoke-tested on a synthetic temporary dataset only. No production model trained on a real email corpus is included. |
| DL | LSTM, BiLSTM, DistilBERT training scripts and inference adapters | Scripts are implemented but not run on an email corpus; install `requirements-dl.txt`, train and validate. |
| GuardianRisk-X | Weighted evidence fusion; opt-in URL-reputation matches; trusted-MTA SPF/DKIM/DMARC outcomes; missing evidence; model disagreement; provisional severity bands; explainability metadata | Initial heuristic methodology only. Weights and thresholds are not calibrated; score is not a probability. |
| XAI | Local linear/NB feature contributions and tree feature importance; optional SHAP and LIME helpers/endpoints | SHAP/LIME require `requirements-xai.txt`; model support varies. |
| Content/BEC | Urgency, credential, financial and BEC language indicators | Heuristic indicators, not a trained BEC model. |
| URL intelligence | URL parsing, suspicious structure, punycode, lookalike brand heuristics; optional VirusTotal, URLhaus, Google Web Risk and Google Safe Browsing; opt-in reputation fusion | External APIs require keys; no-match/outage is not proof of safety. |
| Redirect/sandbox analysis | Optional urlscan.io remote browser submission and result retrieval | Explicit user opt-in; defaults to private visibility. Still sends the URL to a third party. No in-house sandbox. |
| Sender/header | Sender/Reply-To mismatch, display-name impersonation heuristics, trusted-domain similarity; supplied Authentication-Results are observations only | Supplied headers are not independently authenticated. |
| SPF/DKIM/DMARC | Optional DNS policy and message-authentication helper; DKIM verification and SPF check when optional libraries/context exist | SPF requires original SMTP IP/MAIL FROM/HELO from a trusted MTA. Admin endpoint disabled by default and additionally requires a separate MTA shared secret. Not wired to an inbound mail gateway. |
| Attachment | Static file signature, extension mismatch and SHA-256 analysis; EML attachment inspection; explicit-consent VirusTotal hash-only lookup | Never executes/extracts files. No malware detonation or full AV scanner. |
| QR phishing | Optional QR extraction from image attachments or uploaded images | Requires `requirements-optional.txt`; requires optional OpenCV + Pillow dependencies. |
| Campaign intelligence | TF-IDF similarity clustering API | Basic similarity grouping; not a production campaign graph platform. |
| Behavior | Isolation Forest scoring over numeric sender activity aggregates | Requires consented, representative baseline data; exploratory only. |
| Generative AI | OpenAI-compatible LLM integration, schema-validated/redacted structured evidence prompt, JSON validation and deterministic fallback; explicit UI-triggered request | Requires `LLM_API_KEY` and a compatible endpoint; not configured in this ZIP. No unrestricted tool execution. |
| Backend/database | FastAPI routes; SQLAlchemy models; SQLite local fallback; PostgreSQL config; Alembic migration; scrypt password hashing; HMAC-signed bearer tokens; role checks; user scan history; reports; feedback; processing job ownership | Configure production secrets and run migration. In-memory API throttle is per-process only. |
| Batch processing | MBOX/CSV upload, Celery task and Redis broker/result backend | Requires Redis and worker process; no large-scale load test. |
| Adaptive learning | Persistent feedback, admin review, uncertain candidate queue, model registry with checksums/manual promotion/rollback, PSI drift helper | No automatic retraining or model promotion; human approval required. Admin UI includes feedback queue, registry and active-learning candidate views; model promotion/rollback remains a documented API/CLI workflow. |
| Frontend | React + TypeScript dashboard, scanner, EML/TXT and MBOX/CSV input, threat intelligence, campaign correlation, model readiness, 7-day investigation activity, history/reports, feedback, admin review and settings | npm install timed out in build environment; frontend build must be run locally/CI. |
| Deployment | API and frontend Dockerfiles, Compose with PostgreSQL/Redis/Celery, Alembic entrypoint, Nginx SPA config, CI workflow | Docker images/Compose deployment not run in this environment. No cloud deployment/live URL. |
| Tests | Backend unit/API tests | 33 tests passed in the packaging environment. SQLite Alembic migration, Docker Compose YAML parse, env validation and synthetic ML training/inference/XAI smoke test passed. Frontend TypeScript syntax was checked with temporary React stubs; npm install/build was not verified because package retrieval timed out. Does not replace penetration, load or production acceptance testing. |

## Must still be completed by the project owner before public production deployment

1. Review and record dataset rights/privacy; download and curate real email corpora; retain citations/checksums.
2. Train ML, LSTM, BiLSTM and DistilBERT on the selected email corpus; compare on an independent campaign/time-separated test set.
3. Validate labels, remove leakage, calibrate GuardianRisk-X weights/thresholds, measure uncertainty and choose operating thresholds from a validation set.
4. Configure and test external threat-intelligence and LLM credentials; review provider data-sharing/retention terms.
5. Integrate authentication results from a trusted inbound MTA if reliable SPF/DKIM/DMARC is required.
6. Configure production PostgreSQL/Redis, TLS, strict CORS, secret manager, WAF/gateway rate limits, backups, monitoring, alerting and retention/deletion policy.
7. Run frontend `npm install && npm run build`; run Docker Compose; test all user flows.
8. Conduct security review, dependency scanning, prompt-injection tests, file-upload tests, authorization tests, performance/load tests and privacy review.
9. Deploy using your cloud provider account/domain, verify live frontend/API/database connectivity, and run production acceptance tests.

**Do not describe this release as a validated phishing detection service until the email dataset, model training, calibration and independent evaluation have been completed.**

## Additional explicit limitations

- No RAG knowledge base, multilingual classifier, full graph visualization, inbound mail gateway integration or malware detonation sandbox is included. QR extraction, BEC heuristics and campaign similarity are initial modules.
- LLM is a single evidence-grounded analyst integration, not a multi-agent autonomous system. It has no tool execution capability.
- Model registry and active-learning review are API/CLI workflows; a complete admin UI and automatic retraining pipeline are not included.
- Reports are JSON/CSV; a branded PDF report generator is not included.
- User data deletion endpoints and a retention cleanup script are included, but the cleanup script must be scheduled and external provider retention/backups are outside its control.
- The frontend stores bearer tokens in sessionStorage; consider an HttpOnly secure-cookie/BFF architecture and stronger CSP review before production.
- No independent penetration test, external provider contract review, real corpus model evaluation or cloud deployment has been performed.
