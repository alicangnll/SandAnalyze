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
COPY docker/app-run.sh /usr/local/bin/sandanalyze-run.sh
COPY templates/ ./templates/
COPY static/ ./static/
# Emulation writes into the rootfs (sample bin/, dropped files), so it is owned by the service account.
COPY --chown=10001:10001 examples/rootfs/ ./examples/rootfs/

# Unprivileged service account on a high UID/GID. Application code stays root-owned and
# read-only for the service; only the state directories below (Docker-managed volumes)
# are writable.
RUN groupadd --gid 10001 sandanalyze && \
    useradd --system --uid 10001 --gid 10001 --home-dir /tmp --shell /usr/sbin/nologin sandanalyze && \
    mkdir -p /app/uploads /app/cases /app/reports /app/sessions /app/yara /app/symbols /app/annotations && \
    chown sandanalyze:sandanalyze \
        /app/uploads /app/cases /app/reports /app/sessions /app/yara /app/symbols /app/annotations

USER sandanalyze

EXPOSE 5050

HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5050/api/health >/dev/null && grep -q up /sys/class/net/eth0/operstate || exit 1

# One worker process: the JWT session registry is kept in memory, so raising --workers
# would invalidate sessions. CPU-heavy analyses run in their own subprocesses regardless.
# The entrypoint also re-attaches the app when the egress-guard container it shares a network
# namespace with is restarted.
CMD ["/bin/sh", "/usr/local/bin/sandanalyze-run.sh"]
