# Build stage: only collects wheels. Nothing installed here (compilers included) ships further.
FROM python:3.12-slim AS wheels

RUN apt-get update && apt-get install -y --no-install-recommends build-essential \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /wheels

COPY requirements.txt .
RUN pip wheel --no-cache-dir --wheel-dir /wheels -r requirements.txt

# Windows emulation rootfs. Qiling maps PE-format system DLLs from the rootfs; Microsoft's may not
# be shipped, so the image carries the Wine project's build of them (LGPL-2.1+) for both Windows
# profiles. They come from WineHQ's own apt repository: apt verifies the repository signature with
# the key next to this file and the package hashes from the signed index, and the version follows
# the repository, so a new Wine release does not break the build. Only the two DLL packages are
# downloaded and unpacked; nothing is installed. Pass --build-arg WINE_VERSION=<repository version>
# for a reproducible build.
FROM python:3.12-slim AS windows-rootfs
COPY docker/windows-rootfs/winehq-archive-key.pgp /etc/apt/keyrings/winehq-archive-key.pgp
ARG WINE_VERSION=""
RUN codename="$(. /etc/os-release && echo "$VERSION_CODENAME")" \
    && printf 'Types: deb\nURIs: https://dl.winehq.org/wine-builds/debian\nSuites: %s\nComponents: main\nSigned-By: /etc/apt/keyrings/winehq-archive-key.pgp\n' "$codename" \
        > /etc/apt/sources.list.d/winehq.sources \
    && dpkg --add-architecture i386 \
    && apt-get update \
    && cd /tmp \
    && apt-get download "wine-stable-amd64${WINE_VERSION:+=$WINE_VERSION}" "wine-stable-i386${WINE_VERSION:+=$WINE_VERSION}" \
    && mkdir -p /tmp/wine /seed/x8664_windows/Windows/System32 /seed/x86_windows/Windows/System32 \
    && dpkg-deb -x /tmp/wine-stable-amd64_*.deb /tmp/wine/amd64 \
    && dpkg-deb -x /tmp/wine-stable-i386_*.deb /tmp/wine/i386 \
    && cp "$(find /tmp/wine/amd64 -type d -name x86_64-windows)/"*.dll /seed/x8664_windows/Windows/System32/ \
    && cp "$(find /tmp/wine/i386 -type d -name i386-windows)/"*.dll /seed/x86_windows/Windows/System32/ \
    && rm -rf /tmp/wine /tmp/wine-stable-*.deb /var/lib/apt/lists/*

# Runtime stage: no compilers, no gdb, no git - a breached process finds only the application.
FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    HOST=0.0.0.0 \
    PORT=5050 \
    SANDANALYZE_THREADS=16 \
    SANDANALYZE_MAX_JOBS=4

RUN apt-get update && apt-get install -y --no-install-recommends \
    ca-certificates \
    curl \
    p7zip-full \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app

COPY requirements.txt .
COPY --from=wheels /wheels /wheels
RUN pip install --no-cache-dir --no-index --find-links /wheels -r requirements.txt && rm -rf /wheels

COPY app.py ./
COPY sandanalyze/ ./sandanalyze/
COPY docker/app-run.sh /usr/local/bin/sandanalyze-run.sh
COPY templates/ ./templates/
COPY static/ ./static/
# Jobs emulate in private copies made under the rootfs directory, so it is owned by the service account.
COPY --chown=10001:10001 examples/rootfs/ ./examples/rootfs/
# Windows DLLs for emulation, root-owned and therefore read-only for the service. The entrypoint
# copies them into the rootfs volume on first start; a rebuild never updates a volume that exists.
COPY --from=windows-rootfs /seed/ /opt/sandanalyze/windows-rootfs/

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

HEALTHCHECK --interval=30s --timeout=5s --start-period=120s --retries=3 \
    CMD curl -fsS http://127.0.0.1:5050/api/health >/dev/null && grep -q up /sys/class/net/eth0/operstate || exit 1

# One worker process: the JWT session registry is kept in memory, so raising --workers
# would invalidate sessions. CPU-heavy analyses run in their own subprocesses regardless.
# The entrypoint also re-attaches the app when the egress-guard container it shares a network
# namespace with is restarted.
CMD ["/bin/sh", "/usr/local/bin/sandanalyze-run.sh"]
