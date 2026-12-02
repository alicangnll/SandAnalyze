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

	var lastWritten int64
	m, err := acquireDisk(AcquireOptions{
		Mode:       "disk",
		Source:     srcPath,
		OutPath:    outPath,
		BlockSize:  32 * 1024,
		SkipErrors: true,
		OnProgress: func(written, expected int64, mbps float64) {
			lastWritten = written
		},
	})
	if err != nil {
		t.Fatalf("acquireDisk failed: %v", err)
	}
	if m.RawSHA256 != wantHex {
		t.Fatalf("SHA-256 mismatch: got %s want %s", m.RawSHA256, wantHex)
	}
	if lastWritten != int64(len(payload)) {
		t.Fatalf("OnProgress mismatch: got %d want %d", lastWritten, len(payload))
	}
}
