# EmailGuardian AI — end-to-end release roadmap

This is the ordered execution plan. The current ZIP contains code for most components, but external data, training, provider credentials, security review and cloud resources remain owner tasks. See `IMPLEMENTATION_STATUS.md` for exact status.

## Release 0 — Repository foundation
- Extract and install Python dependencies.
- Run `python -m pytest -q`.
- Run FastAPI and React locally; run `npm install && npm run build`.
- Keep the original SMS-derived classifier isolated; do not use it as an email model.
- Copy `.env.example`; generate unique secrets.
- Confirm migration with `alembic upgrade head`.

## Release 1 — Dataset and email ML/DL research
- Review source rights/privacy and create dataset manifests.
- Download selected corpora; keep raw messages out of Git.
- Normalize labels to malicious=0, legitimate=1; verify source label conventions.
- Merge corpora while preserving source, campaign/template and date metadata.
- Remove exact duplicates, conflicting labels and near duplicates.
- Create campaign-aware or time-based holdouts; disclose random split when metadata is absent.
- Train calibrated ML models with `emailguardian.train_email_models`.
- Train LSTM, BiLSTM and DistilBERT with separate train/validation/test partitions.
- Run `scripts/compare_models.py`; compare PR-AUC, recall, F1, FPR, Brier score, latency and model size.
- Evaluate on an independent holdout corpus and inspect error examples.

## Release 2 — GuardianRisk-X and cybersecurity intelligence
- Validate content, BEC, URL, sender, header, attachment and model signals.
- Verify sender/domain intelligence and lookalike handling.
- Configure threat feed providers and measure availability/rate limits.
- Use urlscan only after explicit submission consent; never fetch untrusted URLs from the API server.
- Verify SPF/DKIM/DMARC only with trusted MTA context and original message bytes.
- Calibrate GuardianRisk-X weights and risk bands on validation data.
- Test missing evidence, conflicting ML/DL outputs and uncertainty.
- Validate explanations against model attribution and investigation evidence.

## Release 3 — Generative AI and adaptive learning
- Configure an LLM provider; verify output schema and fallback behavior.
- Test prompt injection and untrusted evidence strings.
- Keep LLM tools disabled unless separately reviewed and allow-listed.
- Review feedback before it enters a training set.
- Monitor drift; register model versions; manually approve promotion and rollback.
- Evaluate campaign clustering and anomaly detection on consented datasets.

## Release 4 — Backend, frontend and production engineering
- Configure PostgreSQL and Alembic migrations.
- Configure Redis/Celery and job ownership.
- Complete admin workflow, user settings, report exports and user-facing privacy controls.
- Run upload, authorization, prompt-injection, dependency, SAST/DAST, load and privacy tests.
- Configure TLS, strict CORS, secret management, WAF/gateway limits, backups, monitoring and retention scheduler.
- Build and scan Docker images; validate CI/CD.
- Deploy to chosen hosting provider and test live end-to-end flows.

## Research acceptance criteria
- Dataset source/license/label quality documented.
- Campaign/time leakage controlled or limitations disclosed.
- Independent held-out test and cross-corpus evaluation.
- ML/DL baselines and signal ablations.
- Calibrated probability metrics and GuardianRisk-X validation.
- False-positive rate and phishing recall reported.
- Latency, throughput, model size and resource use reported.
- Limitations, failure cases and privacy/security assumptions documented.
