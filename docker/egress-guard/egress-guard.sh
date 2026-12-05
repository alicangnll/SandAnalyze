#!/bin/sh
# SandAnalyze egress guard.
#
# This container owns the network namespace shared by every SandAnalyze container: the app and the
# optional Cloudflare Tunnel sidecars join it. It installs, and keeps watching, an iptables policy
# that refuses every outbound connection to loopback, RFC 1918 private, carrier-grade NAT,
# link-local (cloud metadata) and other non-public destinations. A compromised container therefore
# cannot reach the Docker host, the host's localhost services or the local network; only the public
# internet and Docker's embedded DNS stay reachable. Replies to inbound connections are unaffected.
#
# Any failure here leaves the ready marker unset, so the application never starts behind an
# unfiltered network namespace.
set -eu

CHAIN=SANDEGRESS
READY=/tmp/sandanalyze-egress-ready
DENY4="0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4"
DENY6="::1/128 fc00::/7 fe80::/10 ff00::/8"
EXPECTED4=$(( $(echo $DENY4 | wc -w) + 3 ))   # loopback + established replies + every denied range + final RETURN

log() {
    echo "[egress-guard] $*"
}

install4() {
    iptables -w 5 -N "$CHAIN" 2>/dev/null || iptables -w 5 -F "$CHAIN"
    iptables -w 5 -A "$CHAIN" -o lo -j RETURN
    iptables -w 5 -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for cidr in $DENY4; do
        iptables -w 5 -A "$CHAIN" -d "$cidr" -j REJECT --reject-with icmp-admin-prohibited
    done
    iptables -w 5 -A "$CHAIN" -j RETURN
    iptables -w 5 -C OUTPUT -j "$CHAIN" 2>/dev/null || iptables -w 5 -I OUTPUT 1 -j "$CHAIN"
}

install6() {
    if ! ip6tables -w 5 -S OUTPUT >/dev/null 2>&1; then
        # No usable ip6tables: acceptable only when this namespace has no IPv6 route at all.
        if [ -n "$(ip -6 route show default 2>/dev/null)" ]; then
            log "IPv6 is routed but ip6tables is unavailable"
            return 1
        fi
        log "no IPv6 in this namespace; IPv6 rules skipped"
        return 0
    fi
    ip6tables -w 5 -N "$CHAIN" 2>/dev/null || ip6tables -w 5 -F "$CHAIN"
    ip6tables -w 5 -A "$CHAIN" -o lo -j RETURN
    ip6tables -w 5 -A "$CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j RETURN
    for cidr in $DENY6; do
        ip6tables -w 5 -A "$CHAIN" -d "$cidr" -j REJECT --reject-with icmp6-adm-prohibited
    done
    ip6tables -w 5 -A "$CHAIN" -j RETURN
    ip6tables -w 5 -C OUTPUT -j "$CHAIN" 2>/dev/null || ip6tables -w 5 -I OUTPUT 1 -j "$CHAIN"
}

disable_ipv6() {
    # The host's global IPv6 addresses are not in any deny list: with IPv6 switched off on the
    # container interface there is no route to them at all. Loopback keeps ::1.
    for ifc in /proc/sys/net/ipv6/conf/eth0/disable_ipv6 /proc/sys/net/ipv6/conf/default/disable_ipv6; do
        [ -w "$ifc" ] && echo 1 >"$ifc" 2>/dev/null || true
    done
}

intact() {
    iptables -w 5 -C OUTPUT -j "$CHAIN" >/dev/null 2>&1 || return 1
    [ "$(iptables -w 5 -S "$CHAIN" 2>/dev/null | grep -c '^-A ')" -eq "$EXPECTED4" ] || return 1
    if ip6tables -w 5 -S OUTPUT >/dev/null 2>&1; then
        ip6tables -w 5 -C OUTPUT -j "$CHAIN" >/dev/null 2>&1 || return 1
    fi
    return 0
}

install_policy() {
    install4
    install6
}

rm -f "$READY"
log "installing egress policy for this network namespace"
install_policy
disable_ipv6
touch "$READY"
log "egress policy active: $(echo $DENY4 | wc -w) non-public destination ranges are refused"

while true; do
    sleep 15
    disable_ipv6
    if ! intact; then
        log "egress policy changed unexpectedly; reinstalling"
        rm -f "$READY"
        install_policy
        touch "$READY"
    fi
done
