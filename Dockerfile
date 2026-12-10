FROM python:3.12-alpine AS builder

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1

WORKDIR /build

# hadolint ignore=DL3018
RUN apk add --no-cache build-base linux-headers && \
    python -m venv /opt/venv

COPY requirements.txt ./
RUN /opt/venv/bin/pip install --no-cache-dir -r requirements.txt

FROM python:3.12-alpine AS runtime

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PATH="/opt/venv/bin:$PATH" \
    SYSPULSE_HOST="0.0.0.0" \
    SYSPULSE_PORT="8000"

WORKDIR /app

RUN addgroup -g 10001 -S syspulse && \
    adduser -u 10001 -S -G syspulse -H -s /sbin/nologin syspulse

COPY --from=builder --chown=syspulse:syspulse /opt/venv /opt/venv
COPY --chown=syspulse:syspulse app ./app

USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["python", "-c", "import os, sys, urllib.request; port = os.environ.get('SYSPULSE_PORT', '8000').strip() or '8000'; resp = urllib.request.urlopen(f'http://127.0.0.1:{port}/health', timeout=3); sys.exit(0 if resp.status == 200 else 1)"]

CMD ["python", "-c", "import uvicorn; from app.config import load_settings; s = load_settings(); uvicorn.run('app.main:app', host=s.host, port=s.port, log_level=s.log_level.lower(), access_log=False)"]
