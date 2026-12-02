# Testing guide

## Backend unit tests

```powershell
python -m pytest -q
```

The included suite covers API route basics, text cleaning, URL/sender/header heuristics, dataset label mapping and campaign splits, GuardianRisk-X uncertainty/conflicts, attachment static inspection, password/token helpers and drift scoring.

## Training pipeline smoke test

Use a small synthetic corpus only to verify the training code executes. Never report these results as project performance:

```powershell
python -m emailguardian.train_email_models --data path\to\rights-reviewed-email-corpus.csv --output artifacts\email_ml --quick
```

For a real acceptance run, use your selected labelled corpus and a documented holdout. Compare with the independent validation dataset; do not tune on the final test set.

## Frontend

```powershell
cd frontend
npm install
npm run build
npm run dev
```

The packaging environment could not fetch npm packages; this build must be verified on the developer machine or in GitHub Actions.

## Docker stack

```powershell
Copy-Item .env.example .env
# Replace all sample secrets first
docker compose up --build
```

Verify `/health`, `/docs`, registration/login, single email, EML attachment analysis, MBOX/CSV batch, job ownership, feedback review, history/report access and deletion.

## Security and performance acceptance

- Test oversized, malformed and adversarial EML/MBOX/CSV uploads.
- Test executable extensions, MIME spoofing and archive bombs without executing/extracting samples.
- Test user A cannot read/delete user B's scans, reports or jobs.
- Test admin endpoints reject non-admin users.
- Test prompt injection strings in all evidence fields.
- Test rate limits through the production gateway (the built-in limiter is process-local).
- Test provider timeouts, rate limits and no-result cases.
- Test model disagreement and missing data.
- Measure concurrent API requests, batch throughput, CPU/RAM, model latency and queue recovery.
- Run dependency, container, SAST/DAST and penetration testing before public exposure.
