package main

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestEmbeddedUIAndSemverUpdater(t *testing.T) {
	if !strings.Contains(embeddedUIHTML, "SandAcquire GitHub Update Manager") {
		t.Fatal("embedded ui.html missing GitHub Update Manager markup")
	}
	if !strings.Contains(embeddedUIHTML, "/api/acquire") || !strings.Contains(embeddedUIHTML, "/api/update/check") {
		t.Fatal("embedded ui.html missing expected API endpoints")
	}
	if !isNewerVersion("2.1.1", "1.0.0") {
		t.Fatal("expected 2.1.1 > 1.0.0")
	}
	if isNewerVersion("1.0.0", "1.0.0") {
		t.Fatal("expected 1.0.0 == 1.0.0 to be false")
	}
	if isNewerVersion("0.9.9", "1.0.0") {
		t.Fatal("expected 0.9.9 < 1.0.0")
	}
}

func TestStreamAcquireAndProgressCallback(t *testing.T) {
	dir := t.TempDir()
	srcPath := filepath.Join(dir, "sample.bin")
	outPath := filepath.Join(dir, "sample.raw")

	payload := make([]byte, 128*1024)
	for i := range payload {
		payload[i] = byte(i * 31)
	}
	if err := os.WriteFile(srcPath, payload, 0o600); err != nil {
		t.Fatal(err)
	}
	wantSum := sha256.Sum256(payload)
	wantHex := hex.EncodeToString(wantSum[:])

	// Disk acquisition is restricted to device nodes; the streaming/verification path is
	// exercised directly with the file's reader.
	if _, err := acquireDisk(AcquireOptions{Mode: "disk", Source: srcPath, OutPath: filepath.Join(dir, "refused.raw")}); err == nil {
		t.Fatal("expected disk acquisition of a regular file to be refused")
	}
	var lastWritten int64
	m, err := func() (*AcquireManifest, error) {
		f, err := os.Open(srcPath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return streamCopyWithHashes(f, srcPath, AcquireOptions{
			Mode:       "disk",
			Source:     srcPath,
			OutPath:    outPath,
			BlockSize:  32 * 1024,
			SkipErrors: true,
			Verify:     true,
			CaseID:     "CASE-2026-001",
			EvidenceID: "EV-01",
			Examiner:   "Analyst",
			OnProgress: func(written, expected int64, mbps float64) {
				lastWritten = written
			},
		}, 0, "unit test stream")
	}()
	if err != nil {
		t.Fatalf("streamCopyWithHashes failed: %v", err)
	}
	if m.RawSHA256 != wantHex || !m.Verified || m.VerifiedSHA256 != wantHex || !m.ReadOnlyLocked {
		t.Fatalf("ISO/IEC 27037 verification mismatch: verified=%v locked=%v got=%s want=%s", m.Verified, m.ReadOnlyLocked, m.VerifiedSHA256, wantHex)
	}
	if err := writeManifest(outPath+".manifest.json", m); err != nil {
		t.Fatalf("writeManifest failed: %v", err)
	}
	if _, err := os.Stat(outPath + ".sha256"); err != nil {
		t.Fatalf("missing .sha256 sidecar: %v", err)
	}
	if _, err := os.Stat(outPath + ".audit.txt"); err != nil {
		t.Fatalf("missing .audit.txt certificate: %v", err)
	}
	if lastWritten != int64(len(payload)) {
		t.Fatalf("OnProgress mismatch: got %d want %d", lastWritten, len(payload))
	}
}

func TestPeerCryptoTLSAndLocalInspect(t *testing.T) {
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i)
	}
	pt := []byte(`{"mode":"mem","source":"pid:42"}`)
	blob, err := aesGCMEncrypt(key, pt)
	if err != nil {
		t.Fatalf("encrypt failed: %v", err)
	}
	got, err := aesGCMDecrypt(key, blob)
	if err != nil || string(got) != string(pt) {
		t.Fatalf("decrypt mismatch: %v / %s", err, string(got))
	}
	blob[len(blob)-1] ^= 0xFF
	if _, err := aesGCMDecrypt(key, blob); err == nil {
		t.Fatal("expected tampered ciphertext to fail authentication")
	}

	cert, fp, err := generateSelfSignedTLS()
	if err != nil || len(cert.Certificate) == 0 || len(fp) != 64 {
		t.Fatalf("TLS cert generation failed: err=%v fp=%s", err, fp)
	}

	p := filepath.Join(t.TempDir(), "test.exe")
	_ = os.WriteFile(p, append([]byte("MZ\x90\x00"), make([]byte, 256)...), 0o600)
	res, err := inspectLocalFile(p)
	if err != nil || res["magic"] != "PE / Windows Executable (MZ)" {
		t.Fatalf("inspectLocalFile failed: err=%v res=%v", err, res)
	}

	// Hardening: IP/CIDR allowlist & brute-force lockout
	ips, cidrs, err := parseAllowlist("127.0.0.1, 10.0.0.0/24")
	if err != nil {
		t.Fatalf("parseAllowlist failed: %v", err)
	}
	ps := &peerServer{allowedIPs: ips, allowedCIDRs: cidrs, authFails: map[string]*authFailState{}}
	if !ps.checkIPAllowed("127.0.0.1:5555") || !ps.checkIPAllowed("10.0.0.42:9999") {
		t.Fatal("expected allowlisted IPs to pass")
	}
	if ps.checkIPAllowed("192.168.99.5:1234") {
		t.Fatal("expected non-allowlisted IP to be blocked")
	}
	for i := 0; i < maxAuthFailures; i++ {
		ps.recordAuthFailure("10.0.0.42:9999")
	}
	if !ps.isIPLocked("10.0.0.42:9999") {
		t.Fatal("expected IP to be locked after maxAuthFailures")
	}
	ps.recordAuthSuccess("10.0.0.42:9999")
	if ps.isIPLocked("10.0.0.42:9999") {
		t.Fatal("expected auth success to clear lockout")
	}
}
