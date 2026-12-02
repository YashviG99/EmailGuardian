#!/bin/sh
set -eu

# Compose already waits for the dependency health checks. The migration
# command remains deliberately fail-fast: the API is never started against a
# database that could not be authenticated or migrated.
python scripts/validate_env.py
alembic upgrade head
exec uvicorn emailguardian.api:app --host 0.0.0.0 --port 8000 --proxy-headers
