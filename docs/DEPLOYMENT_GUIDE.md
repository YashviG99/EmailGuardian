# Deployment guide — pre-production to live

## A. Local acceptance

1. Copy `.env.example` to `.env`; set random `AUTH_SECRET`, `POSTGRES_PASSWORD`, `ADMIN_PASSWORD`; keep provider keys empty until approved.
2. Run backend tests: `python -m pytest -q`.
3. Run frontend: `cd frontend; npm install; npm run build; npm run dev`.
4. Verify `GET /health`, `/docs`, register/login, single `.eml`, MBOX/CSV batch, history, report, feedback and admin endpoints.
5. Train an email ML model and optionally DL models; restart API; verify `/models` and `/models/compare`.
6. Run Docker: `docker compose up --build`; verify frontend, API, database, Redis and Celery worker health.

The Compose API and worker use `PGPASSWORD` with a password-free PostgreSQL URL. This avoids URL parsing failures when a generated password contains URL-reserved characters. `POSTGRES_PASSWORD` does not rotate an already-initialized PostgreSQL volume; rotate that role in place with `docker compose exec -u postgres postgres psql ...`. Never use `docker compose down -v` for recovery.

## B. Production architecture

Recommended separation:

- React static frontend behind CDN/HTTPS.
- FastAPI API service behind HTTPS reverse proxy/WAF.
- PostgreSQL managed database with private networking and automated backups.
- Redis managed/private for Celery queue and task results.
- Celery worker in a separate service/container with constrained CPU/memory.
- Model artifacts stored in immutable versioned object storage or mounted read-only.
- Secrets stored in provider secret manager, not environment files committed to Git.
- Centralized logs/metrics/traces with PII redaction and alerting.

## C. Production environment

Set at minimum:

- `AUTH_SECRET` — unique, high-entropy secret.
- `DATABASE_URL` — managed PostgreSQL URL with TLS as required by provider.
- `REDIS_URL` — private Redis endpoint.
- `CORS_ORIGINS` — exact frontend origin(s), no wildcard.
- `ADMIN_EMAIL`, `ADMIN_PASSWORD` — bootstrap admin; rotate after setup.
- `VITE_API_URL` — public HTTPS API base URL at frontend build time.
- Optional threat-feed and LLM keys only after provider/privacy review.

Do not set the sample values from `.env.example` in production.

## D. Build and deploy

1. Push the reviewed repository to GitHub; protect the main branch.
2. Confirm GitHub Actions passes backend tests and frontend build.
3. Build and scan Docker images.
4. Provision PostgreSQL and Redis; test backups/restores.
5. Configure secrets and private networking.
6. Deploy API and run `alembic upgrade head` as a release step.
7. Deploy Celery worker with matching code/artifact versions.
8. Build/deploy frontend with production `VITE_API_URL`.
9. Configure TLS, DNS, WAF/gateway, rate limits, security headers and health checks.
10. Run production smoke tests with synthetic emails only.
11. Confirm logs do not contain raw email bodies, passwords, API keys or sensitive URLs.
12. Verify deletion/retention, backup restoration and rollback procedures.

## E. Release gate

Do not publicly market detection accuracy until real email data has been rights-reviewed, models have been trained and independently evaluated, GuardianRisk-X has been calibrated, and false-positive behavior has been measured. A demo deployment may be released earlier only with a visible research/heuristic disclaimer and no sensitive email uploads.

No cloud provider, account, domain, credentials or live deployment URL is included in this package.
