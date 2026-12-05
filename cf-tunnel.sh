#!/bin/sh
# SandAnalyze - on-demand Cloudflare Tunnel launcher.
#
#   ./cf-tunnel.sh            start the named tunnel (asks for the tunnel token, input hidden)
#   ./cf-tunnel.sh quick      start an ephemeral https://<name>.trycloudflare.com tunnel (no account)
#   ./cf-tunnel.sh status     show the tunnel containers and the ephemeral URL if one is running
#   ./cf-tunnel.sh stop       close public access
#
# The token is typed by hand and handed to the cloudflared container for this launch only: it is
# never written to .env, to disk or to the shell history. In Cloudflare Zero Trust the tunnel's
# public hostname must point to http://localhost:5050 (or http://sandanalyze:5050).
set -eu

cd "$(dirname "$0")"
BOTH_PROFILES="--profile tunnel --profile tunnel-quick"

log() {
    printf '%s\n' "$*"
}

running() {
    [ -n "$(docker compose $BOTH_PROFILES ps -q "$1" --status running 2>/dev/null)" ]
}

# Log lines of the current run only: a restarted container keeps the lines of earlier runs.
current_log() {
    id=$(docker compose $BOTH_PROFILES ps -q "$1" 2>/dev/null)
    [ -n "$id" ] || return 0
    docker compose $BOTH_PROFILES logs --no-log-prefix --since "$(docker inspect -f '{{.State.StartedAt}}' "$id")" "$1" 2>/dev/null | tr -d '\033'
}

quick_url() {
    current_log tunnel-quick | grep -o 'https://[a-z0-9-]*\.trycloudflare\.com' | tail -n 1
}

# Blocks until cloudflared reports a registered connection (or the sidecar gives up).
wait_registered() {
    i=0
    while [ "$i" -lt 45 ]; do
        if current_log "$1" | grep -q 'Registered tunnel connection'; then
            return 0
        fi
        if ! running "$1"; then
            return 1
        fi
        sleep 2
        i=$((i + 1))
    done
    return 1
}

# A tunnel token is base64 JSON holding the account tag, tunnel ID and secret. Decoding it is a
# courtesy check only; available tools differ per host, so a missing decoder is not an error.
looks_like_token() {
    case "$1" in
        eyJ*) ;;
        *) return 1 ;;
    esac
    decoded=$(printf '%s' "$1" | base64 -d 2>/dev/null || printf '%s' "$1" | base64 -D 2>/dev/null || true)
    [ -z "$decoded" ] || printf '%s' "$decoded" | grep -q '"t"'
}

prompt_token() {
    saved_stty=$(stty -g 2>/dev/null || true)
    # Disable terminal echo before printing the prompt, so not even an immediate paste is shown.
    [ -n "$saved_stty" ] && stty -echo
    printf 'Cloudflare tunnel token (input hidden): '
    IFS= read -r SANDANALYZE_TUNNEL_TOKEN || SANDANALYZE_TUNNEL_TOKEN=""
    [ -n "$saved_stty" ] && stty "$saved_stty"
    printf '\n'
    export SANDANALYZE_TUNNEL_TOKEN
}

start_named() {
    if running tunnel; then
        log "Named tunnel already running. ./cf-tunnel.sh stop closes it."
        return
    fi
    prompt_token
    # Tolerate a pasted full command such as: cloudflared.exe service install eyJ...
    SANDANALYZE_TUNNEL_TOKEN=${SANDANALYZE_TUNNEL_TOKEN##* }
    SANDANALYZE_TUNNEL_TOKEN=$(printf '%s' "$SANDANALYZE_TUNNEL_TOKEN" | tr -d ' \r\n')
    export SANDANALYZE_TUNNEL_TOKEN
    if [ -z "$SANDANALYZE_TUNNEL_TOKEN" ]; then
        log "No token entered; nothing was started."
        exit 1
    fi
    if ! looks_like_token "$SANDANALYZE_TUNNEL_TOKEN"; then
        log "That does not look like a tunnel token (it starts with eyJ and decodes to JSON with a tunnel id)."
        exit 1
    fi
    log "Starting the named tunnel..."
    if ! docker compose --profile tunnel up -d --wait tunnel; then
        unset SANDANALYZE_TUNNEL_TOKEN
        log "Tunnel did not start (see the Compose error above)."
        exit 1
    fi
    if ! wait_registered tunnel; then
        log "Cloudflare did not accept the connector. Recent cloudflared output:"
        # The token reaches awk through its environment, never through a command line visible in `ps`.
        current_log tunnel | SA_TUNNEL_TOKEN="$SANDANALYZE_TUNNEL_TOKEN" awk '!index($0, ENVIRON["SA_TUNNEL_TOKEN"])' | grep -v '^$' | tail -n 8 | sed 's/^/  /' || true
        unset SANDANALYZE_TUNNEL_TOKEN
        # Do not leave a sidecar crash-looping on an invalid token.
        docker compose --profile tunnel rm -sf tunnel >/dev/null 2>&1 || true
        exit 1
    fi
    unset SANDANALYZE_TUNNEL_TOKEN
    log "Tunnel is registered with Cloudflare."
    log "Public hostname: in Cloudflare Zero Trust route it to http://localhost:5050 (http://sandanalyze:5050 also works)."
    log "The admin password is in: docker compose logs sandanalyze | grep \"password :\" | tail -n 1"
    log "Close public access with: ./cf-tunnel.sh stop"
}

start_quick() {
    if running tunnel-quick; then
        log "Ephemeral tunnel already running: $(quick_url)"
        return
    fi
    log "Starting an ephemeral tunnel (no Cloudflare account needed)..."
    if ! docker compose --profile tunnel-quick up -d --wait tunnel-quick || ! wait_registered tunnel-quick; then
        log "Tunnel did not register with Cloudflare. Check: docker compose logs tunnel-quick"
        exit 1
    fi
    url=$(quick_url)
    if [ -z "$url" ]; then
        log "No URL yet. Check: docker compose logs tunnel-quick"
        exit 1
    fi
    # The new hostname needs a moment to propagate in DNS (anything from seconds to about a minute).
    log "Waiting for the hostname to become reachable..."
    i=0
    while [ "$i" -lt 40 ]; do
        [ "$(curl -s -o /dev/null -m 10 -w '%{http_code}' "$url/api/health" 2>/dev/null)" = "200" ] && break
        sleep 3
        i=$((i + 1))
    done
    log ""
    log "Ephemeral public URL: $url"
    log "It changes on every start and lives only while the container runs."
    log "The admin password is in: docker compose logs sandanalyze | grep \"password :\" | tail -n 1"
    log "Close public access with: ./cf-tunnel.sh stop"
}

case "${1:-}" in
    "" | start)
        start_named
        ;;
    quick)
        start_quick
        ;;
    status)
        docker compose $BOTH_PROFILES ps -a tunnel tunnel-quick 2>/dev/null || true
        if running tunnel-quick; then
            log "Ephemeral URL: $(quick_url)"
        fi
        ;;
    stop)
        docker compose $BOTH_PROFILES stop tunnel tunnel-quick 2>/dev/null || true
        log "Public access closed."
        ;;
    *)
        log "Usage: ./cf-tunnel.sh [start|quick|status|stop]"
        exit 2
        ;;
esac
