# syntax=docker/dockerfile:1

FROM python:3.13-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    COMPLY_DATA_DIR=/var/lib/comply \
    COMPLY_PUBLIC_URL=http://localhost:8420

WORKDIR /app

COPY pyproject.toml README.md LICENSE THIRD_PARTY_NOTICES.md ./
COPY comply ./comply

RUN pip install --no-cache-dir ".[prod]" \
    && useradd --create-home --uid 10001 --shell /usr/sbin/nologin comply \
    && mkdir -p /var/lib/comply \
    && chown -R comply:comply /var/lib/comply

USER comply
VOLUME ["/var/lib/comply"]
EXPOSE 8420

HEALTHCHECK --interval=30s --timeout=4s --start-period=8s --retries=3 \
    CMD python -c "import urllib.request; urllib.request.urlopen('http://127.0.0.1:8420/healthz', timeout=3)"

# One worker is intentional: SQLite, login throttling, and rate-limit state are node-local.
# Threads provide concurrency inside the single worker.
CMD ["gunicorn", "--workers", "1", "--threads", "16", "--timeout", "60", "--bind", "0.0.0.0:8420", "--access-logfile", "-", "--error-logfile", "-", "comply.server.app:create_app()"]
