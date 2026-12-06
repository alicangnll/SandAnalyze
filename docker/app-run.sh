#!/bin/sh
# SandAnalyze application supervisor (container entrypoint).
#
# Runs gunicorn and watches the network interface. The application has no network namespace of
# its own: it joins the egress-filtered namespace owned by the guard container. Should that
# container restart, this process is left behind in a dead namespace (eth0 disappears). Exiting
# then makes Docker start the application again, which re-attaches it to the guard's live
# namespace instead of leaving a service that looks alive but is unreachable.
set -eu

# First start only: a new rootfs volume is empty and a rebuild never refills one that exists, so
# the Windows DLLs bundled with the image are installed here, as the service user. If that fails
# the application still starts and the Environment panel reports what is missing.
python3 -m sandanalyze.rootfs_setup --install-bundled \
    || echo "sandanalyze: the Windows rootfs bundled with the image could not be installed (see above)" >&2

gunicorn --worker-class gthread --workers 1 --threads "${SANDANALYZE_THREADS:-16}" --timeout 600 --keep-alive 5 \
    --worker-tmp-dir /dev/shm --bind "${HOST:-0.0.0.0}:${PORT:-5050}" app:app &
APP_PID=$!

link_lost=0
while kill -0 "$APP_PID" 2>/dev/null; do
    sleep 10
    if grep -q up /sys/class/net/eth0/operstate 2>/dev/null; then
        link_lost=0
        continue
    fi
    link_lost=$((link_lost + 1))
    if [ "$link_lost" -ge 2 ]; then
        echo "sandanalyze: network namespace lost (the egress guard restarted); exiting to re-attach" >&2
        kill "$APP_PID" 2>/dev/null || true
        sleep 3
        kill -9 "$APP_PID" 2>/dev/null || true
        exit 1
    fi
done
wait "$APP_PID"
