#!/usr/bin/env bash
set -euo pipefail

# Wait for the database, then apply migrations before serving.
echo "Applying database migrations..."
flask --app wsgi db upgrade

echo "Starting Gunicorn..."
exec gunicorn \
    --bind 0.0.0.0:5000 \
    --workers "${GUNICORN_WORKERS:-3}" \
    --timeout "${GUNICORN_TIMEOUT:-60}" \
    --access-logfile - \
    --error-logfile - \
    wsgi:app
