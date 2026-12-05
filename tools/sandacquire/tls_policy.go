package main

import (
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
)

// leafFingerprint is the SHA-256 of the server's leaf certificate.
func leafFingerprint(cs tls.ConnectionState) string {
	if len(cs.PeerCertificates) == 0 {
		return ""
	}
	sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
	return hex.EncodeToString(sum[:])
}

// chainTrusted reports whether the server chain validates against the system roots and host name.
func chainTrusted(cs tls.ConnectionState) bool {
	if len(cs.PeerCertificates) == 0 {
		return false
	}
	inters := x509.NewCertPool()
	for _, c := range cs.PeerCertificates[1:] {
		inters.AddCert(c)
	}
	_, err := cs.PeerCertificates[0].Verify(x509.VerifyOptions{DNSName: cs.ServerName, Intermediates: inters})
	return err == nil
}

// serverTransport builds the HTTPS transport used towards the SandAnalyze server:
//   - a chain that validates against the system roots is always accepted;
//   - otherwise the leaf must match the pinned SHA-256 returned by `currentPin`;
//   - with no pin yet, `onFirstSeen` may accept the first leaf (trust on first use) and report it.
//
// Without a valid chain, a pin or an explicit first-use hook the handshake always fails.
// `currentPin` is read on every handshake so a pin learned on first use applies to later connections.
func serverTransport(currentPin func() string, onFirstSeen func(fp string)) *http.Transport {
	return &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion:         tls.VersionTLS12,
			InsecureSkipVerify: true, // replaced by the checks in VerifyConnection
			VerifyConnection: func(cs tls.ConnectionState) error {
				if chainTrusted(cs) {
					return nil
				}
				fp := leafFingerprint(cs)
				if fp == "" {
					return fmt.Errorf("server presented no certificate")
				}
				pinnedFP := strings.ToLower(strings.TrimSpace(currentPin()))
				if pinnedFP != "" {
					if subtle.ConstantTimeCompare([]byte(fp), []byte(pinnedFP)) == 1 {
						return nil
					}
					return fmt.Errorf("server TLS fingerprint mismatch: expected %s got %s", pinnedFP[:16], fp[:16])
				}
				if onFirstSeen != nil {
					onFirstSeen(fp)
					return nil
				}
				return fmt.Errorf("server certificate is not trusted by the system and no fingerprint is pinned")
			},
		},
	}
}

// requireSecureServerURL accepts https:// URLs, and plain http only for loopback test setups:
// the enrollment token must never travel over a network in clear text.
func requireSecureServerURL(raw string) (string, error) {
	base := strings.TrimRight(strings.TrimSpace(raw), "/")
	u, err := url.Parse(base)
	if err != nil {
		return "", fmt.Errorf("invalid server URL")
	}
	if u.Scheme == "https" && u.Host != "" && u.User == nil {
		return base, nil
	}
	host := u.Hostname()
	if u.Scheme == "http" && (strings.EqualFold(host, "localhost") || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback())) {
		return base, nil
	}
	return "", fmt.Errorf("refusing to connect to %q: use an https:// server URL (plain http is allowed for 127.0.0.1 only)", u.Scheme)
}
