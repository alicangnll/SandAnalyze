FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=5050 \
    SANDANALYZE_THREADS=16 \
    SANDANALYZE_MAX_JOBS=4

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    file \
    gdb-multiarch \
    git \
    p7zip-full \
    ca-certificates \
    curl \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir --upgrade pip && \
    pip install --no-cache-dir -r requirements.txt

COPY app.py ./
COPY sandanalyze/ ./sandanalyze/
COPY templates/ ./templates/
COPY static/ ./static/
COPY examples/rootfs/ ./examples/rootfs/

RUN mkdir -p /app/uploads /app/cases /app/reports /app/sessions /app/yara /app/symbols /app/annotations && \
    useradd -m -u 1000 sandanalyze && \
    chown -R sandanalyze:sandanalyze /app

USER sandanalyze

EXPOSE 5050

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5050/api/status >/dev/null || exit 1

CMD ["sh", "-c", "gunicorn --worker-class gthread --workers 1 --threads ${SANDANALYZE_THREADS:-16} --timeout 600 --keep-alive 5 --bind ${HOST:-0.0.0.0}:${PORT:-5050} app:app"]
