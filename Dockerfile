FROM python:3.12-slim

ENV PYTHONUNBUFFERED=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PIP_NO_CACHE_DIR=1

WORKDIR /app

# System deps: libpq for psycopg (binary wheels usually suffice, but keep curl
# for the healthcheck).
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl \
    && rm -rf /var/lib/apt/lists/*

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .

# Run as a non-root user.
RUN useradd --create-home appuser \
    && mkdir -p /tmp/teta-sessions \
    && chown -R appuser:appuser /app /tmp/teta-sessions
USER appuser

EXPOSE 5000

ENTRYPOINT ["./entrypoint.sh"]
