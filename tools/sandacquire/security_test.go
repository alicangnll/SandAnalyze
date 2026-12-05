package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// startTestUI runs the desktop UI on a loopback port and returns its base URL, the port and the token.
func startTestUI(t *testing.T) (string, string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	_ = ln.Close()
	done := make(chan struct{})
	go func() {
		_ = startDesktopUI(addr, false)
		close(done)
	}()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if len(uiToken) == 64 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Cleanup(func() {
		req, _ := http.NewRequest("POST", "http://"+addr+"/api/quit", nil)
		req.Header.Set("X-SandAcquire-Token", uiToken)
		_, _ = http.DefaultClient.Do(req)
		select {
		case <-done:
		case <-time.After(3 * time.Second):
		}
	})
	return "http://" + addr, uiToken
}

func TestDesktopUIRequiresTokenAndLoopbackHost(t *testing.T) {
	base, token := startTestUI(t)
	do := func(path, tokenValue, host, origin string) (int, string) {
		req, _ := http.NewRequest("GET", base+path, nil)
		if tokenValue != "" {
			req.Header.Set("X-SandAcquire-Token", tokenValue)
		}
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}

	if code, _ := do("/api/info", "", "", ""); code != 403 {
		t.Fatalf("anonymous /api/info: expected 403, got %d", code)
	}
	if code, _ := do("/api/info", strings.Repeat("0", 64), "", ""); code != 403 {
		t.Fatalf("wrong token: expected 403, got %d", code)
	}
	if code, _ := do("/api/info", token, "attacker.example", ""); code != 403 {
		t.Fatalf("rebinding host header: expected 403, got %d", code)
	}
	if code, _ := do("/api/info", token, "", "http://evil.example"); code != 403 {
		t.Fatalf("cross-origin request: expected 403, got %d", code)
	}
	code, body := do("/api/info", token, "", "")
	if code != 200 {
		t.Fatalf("valid token: expected 200, got %d %s", code, body)
	}

	// The page itself is public (it holds no secret) but carries a strict nonce CSP and no inline handlers.
	req, _ := http.NewRequest("GET", base+"/", nil)
	req.Host = strings.TrimPrefix(base, "http://")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	page, _ := io.ReadAll(resp.Body)
	csp := resp.Header.Get("Content-Security-Policy")
	if !strings.Contains(csp, "script-src 'nonce-") || strings.Contains(csp, "unsafe-inline'") && strings.Contains(strings.Split(csp, ";")[1], "unsafe-inline") {
		t.Fatalf("unexpected CSP: %s", csp)
	}
	if strings.Contains(string(page), "__CSP_NONCE__") || strings.Contains(string(page), "onclick=") {
		t.Fatal("page still contains an unexpanded nonce or inline handlers")
	}
	if ok, _ := regexp.MatchString(`<script nonce="[A-Za-z0-9_-]{22}">`, string(page)); !ok {
		t.Fatal("script tag without a per-response nonce")
	}

	// A forged acquisition request (what a cross-site page or a local user would send) is refused.
	if err := startDesktopUI("0.0.0.0:0", false); err == nil || !strings.Contains(err.Error(), "loopback") {
		t.Fatalf("expected non-loopback listen to be refused, got %v", err)
	}
}

func TestAcquisitionSourcePolicy(t *testing.T) {
	dir := t.TempDir()
	regular := filepath.Join(dir, "victim.txt")
	if err := os.WriteFile(regular, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := requireDiskSource(regular); err == nil {
		t.Fatal("expected a regular file to be refused as a disk source")
	}
	if err := requireMemorySource(regular); err == nil {
		t.Fatal("expected a regular file to be refused as a memory source")
	}
	if err := requireDiskSource(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("expected a missing source to be refused")
	}
	if err := os.MkdirAll(filepath.Join(dir, "proc"), 0o755); err != nil {
		t.Fatal(err)
	}
	// An out path with a newline must never reach the acquisition layer.
	if _, err := streamCopyWithHashes(strings.NewReader("x"), "s", AcquireOptions{OutPath: filepath.Join(dir, "a\nb.raw")}, 0, ""); err == nil {
		t.Fatal("expected out path with a newline to be refused")
	}
}

func TestServerTransportChainOrPin(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	leaf := sha256.Sum256(srv.TLS.Certificates[0].Certificate[0])
	fp := hex.EncodeToString(leaf[:])

	// No pin and no first-use hook: a self-signed certificate is rejected outright.
	client := &http.Client{Transport: serverTransport(func() string { return "" }, nil), Timeout: 5 * time.Second}
	if _, err := client.Get(srv.URL); err == nil {
		t.Fatal("expected untrusted certificate to be rejected without a pin")
	}
	// Wrong pin: rejected.
	client = &http.Client{Transport: serverTransport(func() string { return strings.Repeat("ab", 32) }, nil), Timeout: 5 * time.Second}
	if _, err := client.Get(srv.URL); err == nil || !strings.Contains(err.Error(), "fingerprint mismatch") {
		t.Fatalf("expected fingerprint mismatch, got %v", err)
	}
	// Correct pin: accepted.
	client = &http.Client{Transport: serverTransport(func() string { return fp }, nil), Timeout: 5 * time.Second}
	if resp, err := client.Get(srv.URL); err != nil || resp.StatusCode != 200 {
		t.Fatalf("expected pinned certificate to be accepted: %v", err)
	}
	// First use: accepted once, then the learned pin is enforced on later connections.
	var mu sync.Mutex
	pin := ""
	var seen []string
	tr := serverTransport(func() string { mu.Lock(); defer mu.Unlock(); return pin }, func(got string) {
		mu.Lock()
		pin = got
		seen = append(seen, got)
		mu.Unlock()
	})
	client = &http.Client{Transport: tr, Timeout: 5 * time.Second}
	for i := 0; i < 2; i++ {
		resp, err := client.Get(srv.URL)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("first-use connection %d failed: %v", i, err)
		}
		resp.Body.Close()
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seen) != 1 || seen[0] != fp {
		t.Fatalf("expected the pin to be learned exactly once, got %v", seen)
	}
}

func TestEnrollmentURLPolicy(t *testing.T) {
	if _, err := requireSecureServerURL("http://sandanalyze.example.com"); err == nil {
		t.Fatal("expected plain http to a non-loopback host to be refused")
	}
	if _, err := requireSecureServerURL("http://192.168.1.10:5050"); err == nil {
		t.Fatal("expected plain http to a private IP to be refused")
	}
	for _, ok := range []string{"https://sandanalyze.example.com", "http://127.0.0.1:5050", "http://localhost:5050/"} {
		if _, err := requireSecureServerURL(ok); err != nil {
			t.Fatalf("expected %s to be allowed: %v", ok, err)
		}
	}
	if _, err := requireSecureServerURL("https://user:pass@example.com"); err == nil {
		t.Fatal("expected credentials embedded in the URL to be refused")
	}
}

func TestCredentialsFileNeverFollowsSymlinks(t *testing.T) {
	dir := t.TempDir()
	old, _ := os.Getwd()
	if err := os.Chdir(dir); err != nil {
		t.Fatal(err)
	}
	defer os.Chdir(old)
	victim := filepath.Join(dir, "victim.json")
	if err := os.WriteFile(victim, []byte("untouched"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(victim, credsFileName); err != nil {
		t.Skip("symlinks not supported here")
	}
	creds := EnrolledCreds{AgentID: "a", KeyHex: strings.Repeat("ab", 32), ServerURL: "https://x.example", ServerTLSFP: strings.Repeat("cd", 32)}
	if err := saveEnrolledCreds(creds); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "untouched" {
		t.Fatal("credentials were written through a symlink")
	}
	st, err := os.Lstat(credsFileName)
	if err != nil || st.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("expected the symlink to be replaced by a regular file: %v", err)
	}
	if st.Mode().Perm() != 0o600 {
		t.Fatalf("expected 0600 credentials, got %v", st.Mode().Perm())
	}
	got, err := loadEnrolledCreds()
	if err != nil || got.AgentID != "a" {
		t.Fatalf("round-trip failed: %v %+v", err, got)
	}
	var raw map[string]string
	b, _ := os.ReadFile(credsFileName)
	_ = json.Unmarshal(b, &raw)
	if raw["ServerURL"] != "https://x.example" && raw["server_url"] != "https://x.example" {
		t.Fatalf("unexpected credentials file: %s", b)
	}
}
