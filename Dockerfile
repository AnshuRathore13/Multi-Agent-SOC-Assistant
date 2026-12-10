# Multi-Agent SOC Assistant - Production Container Image
FROM python:3.13-slim AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONPATH=/app/src \
    API_HOST=0.0.0.0 \
    API_PORT=8000

WORKDIR /app

# Create non-root user for container security
RUN groupadd --gid 10001 socgroup \
    && useradd --uid 10001 --gid socgroup --shell /bin/false --create-home socuser

# Install dependencies first to leverage Docker layer caching
COPY requirements.txt .
RUN pip install --upgrade pip \
    && pip install -r requirements.txt

# Copy application source and incident-response playbooks
COPY src/ ./src/
COPY playbooks/ ./playbooks/
COPY README.md ./README.md

# Ensure writable data directory for SQLite persistence
RUN mkdir -p /app/data && chown -R socuser:socgroup /app

USER socuser

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD python -c "import os, urllib.request; port = os.getenv('API_PORT', '8000'); urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=4)" || exit 1

CMD ["sh", "-c", "uvicorn soc_assistant.api.main:app --host 0.0.0.0 --port ${PORT:-8000}"]
