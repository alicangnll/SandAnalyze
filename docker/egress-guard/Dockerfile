FROM alpine:3.25.0@sha256:69447917796609cfd4bc55d0e4989e311549510ca3c5ee4eb768e25dce5f78bc

RUN apk add --no-cache iptables

COPY egress-guard.sh /usr/local/bin/egress-guard.sh

# Healthy only while the egress policy is installed in this namespace.
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
    CMD test -f /tmp/sandanalyze-egress-ready && iptables -w 2 -C OUTPUT -j SANDEGRESS

ENTRYPOINT ["/bin/sh", "/usr/local/bin/egress-guard.sh"]
