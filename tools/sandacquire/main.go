// SandAcquire — Cross-Platform Forensic Disk & Memory Imager for SandAnalyze.
//
// Zero external dependencies (pure Go stdlib + OS-native syscalls).
// Produces raw disk/memory images (.raw / .dmp) + forensic chain-of-custody
// JSON manifests (MD5, SHA-1, SHA-256, UTC timestamps, bad-sector counts)
// directly compatible with SandAnalyze.
package main

import (
	"compress/gzip"
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

const appVersion = "2.1.2"

// DeviceInfo describes a discoverable disk, partition, or memory source.
type DeviceInfo struct {
	Kind      string `json:"kind"` // disk | partition | memory | process
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	Label     string `json:"label"`
	Readable  bool   `json:"readable"`
}

// AcquireManifest records ISO/IEC 27037 & NIST SP 800-86 chain-of-custody metadata alongside the image.
type AcquireManifest struct {
	Standard         string   `json:"standard"`
	Tool             string   `json:"tool"`
	Version          string   `json:"version"`
	Mode             string   `json:"mode"`
	CaseID           string   `json:"case_id,omitempty"`
	EvidenceID       string   `json:"evidence_id,omitempty"`
	Examiner         string   `json:"examiner,omitempty"`
	Description      string   `json:"description,omitempty"`
	OS               string   `json:"os"`
	Arch             string   `json:"arch"`
	Hostname         string   `json:"hostname"`
	Source           string   `json:"source"`
	OutputFile       string   `json:"output_file"`
	Compressed       bool     `json:"compressed"`
	ReadOnlyLocked   bool     `json:"read_only_locked"`
	StartedUTC       string   `json:"started_utc"`
	FinishedUTC      string   `json:"finished_utc"`
	DurationSec      float64  `json:"duration_sec"`
	BytesWritten     int64    `json:"bytes_written"`
	BlockSize        int      `json:"block_size"`
	BadBlocks        int64    `json:"bad_blocks_zero_filled"`
	BadSectorOffsets []string `json:"bad_sector_offsets,omitempty"`
	RawMD5           string   `json:"raw_md5"`
	RawSHA1          string   `json:"raw_sha1"`
	RawSHA256        string   `json:"raw_sha256"`
	ArchiveSHA256    string   `json:"archive_sha256,omitempty"`
	Verified         bool     `json:"verified"`
	VerifiedUTC      string   `json:"verified_utc,omitempty"`
	VerifiedMD5      string   `json:"verified_md5,omitempty"`
	VerifiedSHA1     string   `json:"verified_sha1,omitempty"`
	VerifiedSHA256   string   `json:"verified_sha256,omitempty"`
	Notes            string   `json:"notes,omitempty"`
}

// AcquireOptions holds user CLI or Desktop GUI acquisition parameters.
type AcquireOptions struct {
	Mode        string
	Source      string
	OutPath     string
	BlockSize   int
	MaxBytes    int64
	SkipErrors  bool
	Compress    bool
	Verify      bool
	CaseID      string
	EvidenceID  string
	Examiner    string
	Description string
	OnProgress  func(written, expected int64, mbps float64)
}

func main() {
	guiFlag := flag.Bool("gui", false, "Launch SandAcquire Desktop Web UI (default when started with no arguments)")
	listenFlag := flag.String("listen", "127.0.0.1:0", "Listen address for Desktop GUI (default: 127.0.0.1:0 auto port)")
	noBrowserFlag := flag.Bool("no-browser", false, "Do not auto-open browser/app window in -gui mode")
	peerFlag := flag.Bool("peer", false, "Start TLS 1.2/1.3 + AES-256-GCM encrypted peer server for remote SandAnalyze control")
	peerListenFlag := flag.String("peer-listen", "0.0.0.0:8766", "Listen address for encrypted peer server (default: 0.0.0.0:8766)")
	peerKeyFlag := flag.String("peer-key", "", "Optional 64-hex AES-256-GCM pairing key (auto-generated if empty)")
	peerAllowFlag := flag.String("peer-allow", "", "Optional comma-separated IP/CIDR allowlist for peer server (e.g. 127.0.0.1,192.168.1.0/24)")
	peerTTLFlag := flag.Int("peer-ttl", 0, "Optional idle auto-shutdown timeout in minutes for peer server (0 = disabled)")
	connectFlag := flag.String("connect", "", "Reverse-connect outbound to a SandAnalyze server URL (e.g. https://sandanalyze.local:5050)")
	enrollTokenFlag := flag.String("enroll-token", "", "Short enrollment token from SandAnalyze (auto-fetches AES-256-GCM key & TLS pin)")
	connectKeyFlag := flag.String("connect-key", "", "Optional manual 64-hex AES-256-GCM key (not needed when using -enroll-token)")
	connectIntFlag := flag.Int("connect-interval", 3, "Poll interval in seconds for -connect reverse-beacon mode")
	checkUpdateFlag := flag.Bool("check-update", false, "Check GitHub for newer SandAnalyze / SandAcquire releases")
	listFlag := flag.Bool("list", false, "List available disks, partitions, and memory sources on this host")
	jsonFlag := flag.Bool("json", false, "Output -list results as JSON")
	modeFlag := flag.String("mode", "", "Acquisition mode: disk | mem | both")
	sourceFlag := flag.String("source", "auto", "Source device/path or memory target (e.g. auto, pid:1234, \\\\.\\PhysicalDrive0, /dev/rdisk0, /dev/block/by-name/userdata)")
	memSourceFlag := flag.String("mem-source", "auto", "Memory source when -mode both is used (default: auto)")
	outFlag := flag.String("out", "", "Output file path (or directory when -mode both)")
	bsFlag := flag.Int("bs", 1024*1024, "Read/write block size in bytes (default: 1 MiB)")
	maxMBFlag := flag.Int64("max-mb", 0, "Optional maximum megabytes to acquire (0 = full source)")
	skipErrFlag := flag.Bool("skip-errors", true, "Zero-fill unreadable sectors/pages and continue (forensic ddrescue behavior)")
	compressFlag := flag.Bool("compress", false, "Gzip-compress output image (.gz) while hashing uncompressed raw stream")
	verifyFlag := flag.Bool("verify", true, "ISO/IEC 27037 independent post-write verification pass (re-read & re-hash from disk)")
	caseIDFlag := flag.String("case-id", "", "Forensic Case ID / Reference (ISO/IEC 27037 chain-of-custody)")
	evidenceIDFlag := flag.String("evidence-id", "", "Forensic Evidence Item ID")
	examinerFlag := flag.String("examiner", "", "Forensic Examiner Name / Badge")
	descFlag := flag.String("description", "", "Evidence description / acquisition notes")
	verFlag := flag.Bool("version", false, "Print version and target platform")

	flag.Usage = func() {
		fmt.Fprintf(os.Stderr, "SandAcquire v%s (%s/%s) — Forensic Disk & Memory Imager for SandAnalyze\n\n", appVersion, runtime.GOOS, runtime.GOARCH)
		fmt.Fprintf(os.Stderr, "Usage:\n")
		fmt.Fprintf(os.Stderr, "  sandacquire -gui [-listen 127.0.0.1:8765] [-no-browser]\n")
		fmt.Fprintf(os.Stderr, "  sandacquire -list\n")
		fmt.Fprintf(os.Stderr, "  sandacquire -check-update\n")
		fmt.Fprintf(os.Stderr, "  sandacquire -mode disk -source <device> -out <image.raw> [-max-mb N] [-compress]\n")
		fmt.Fprintf(os.Stderr, "  sandacquire -mode mem  -source <auto|pid:PID|path> -out <memory.raw> [-max-mb N]\n")
		fmt.Fprintf(os.Stderr, "  sandacquire -mode both -source <disk> -mem-source <auto|pid:PID> -out <output_dir>\n\n")
		fmt.Fprintf(os.Stderr, "Options:\n")
		flag.PrintDefaults()
	}
	flag.Parse()

	if *verFlag {
		fmt.Printf("sandacquire %s (%s/%s)\n", appVersion, runtime.GOOS, runtime.GOARCH)
		return
	}

	if *checkUpdateFlag {
		st := globalUpdater.Check(true)
		if *jsonFlag {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(st)
			return
		}
		fmt.Printf("Current: v%s | Latest on GitHub: v%s | Status: %s\n", st.CurrentVersion, st.LatestVersion, st.Status)
		if st.ReleaseURL != "" {
			fmt.Printf("Release: %s\n", st.ReleaseURL)
		}
		if st.Error != "" {
			fmt.Printf("Error:   %s\n", st.Error)
		}
		return
	}

	if strings.TrimSpace(*connectFlag) != "" || strings.TrimSpace(*enrollTokenFlag) != "" {
		if err := runReverseConnect(*connectFlag, *connectKeyFlag, *enrollTokenFlag, *connectIntFlag); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Reverse-connect failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *peerFlag && !*guiFlag {
		info, err := globalPeer.Start(*peerListenFlag, *peerKeyFlag, *peerAllowFlag, *peerTTLFlag)
		if err != nil {
			fmt.Fprintf(os.Stderr, "[!] Peer server failed: %v\n", err)
			os.Exit(1)
		}
		bundle, _ := json.Marshal(map[string]string{
			"name":            info.Hostname,
			"url":             info.URL,
			"key_hex":         info.KeyHex,
			"tls_fingerprint": info.TLSFP,
		})
		fmt.Fprintf(os.Stderr, "[+] SandAcquire Encrypted Peer Server (TLS + AES-256-GCM) running\n")
		fmt.Fprintf(os.Stderr, "    URL            : %s\n", info.URL)
		fmt.Fprintf(os.Stderr, "    AES-256 Key    : %s\n", info.KeyHex)
		fmt.Fprintf(os.Stderr, "    TLS SHA-256 FP : %s\n", info.TLSFP)
		fmt.Fprintf(os.Stderr, "    Pairing Bundle : %s\n", string(bundle))
		select {}
	}

	// Launch Desktop GUI when -gui is specified OR when double-clicked with no CLI arguments
	if *guiFlag || (len(os.Args) == 1 && !*listFlag && strings.TrimSpace(*modeFlag) == "") {
		if *peerFlag {
			if _, err := globalPeer.Start(*peerListenFlag, *peerKeyFlag, *peerAllowFlag, *peerTTLFlag); err != nil {
				fmt.Fprintf(os.Stderr, "[!] Peer server warning: %v\n", err)
			}
		}
		if err := startDesktopUI(*listenFlag, !*noBrowserFlag); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Desktop UI error: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if *listFlag {
		disks := listDiskSources()
		mems := listMemorySources()
		all := append(disks, mems...)
		if *jsonFlag {
			enc := json.NewEncoder(os.Stdout)
			enc.SetIndent("", "  ")
			_ = enc.Encode(all)
			return
		}
		printDeviceTable(disks, mems)
		return
	}

	mode := strings.ToLower(strings.TrimSpace(*modeFlag))
	if mode != "disk" && mode != "mem" && mode != "both" {
		flag.Usage()
		os.Exit(2)
	}
	if strings.TrimSpace(*outFlag) == "" {
		fmt.Fprintf(os.Stderr, "[!] -out is required.\n")
		os.Exit(2)
	}
	bs := *bsFlag
	if bs < 512 {
		bs = 512
	}
	maxBytes := int64(0)
	if *maxMBFlag > 0 {
		maxBytes = *maxMBFlag * 1024 * 1024
	}

	if mode == "both" {
		if err := os.MkdirAll(*outFlag, 0o755); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Cannot create output directory %s: %v\n", *outFlag, err)
			os.Exit(1)
		}
		ts := time.Now().UTC().Format("20060102_150405Z")
		diskOut := filepath.Join(*outFlag, fmt.Sprintf("disk_%s.raw", ts))
		memOut := filepath.Join(*outFlag, fmt.Sprintf("memory_%s.raw", ts))
		if *compressFlag {
			diskOut += ".gz"
			memOut += ".gz"
		}

		fmt.Fprintf(os.Stderr, "[*] Phase 1/2 — Disk acquisition -> %s\n", diskOut)
		if err := runAcquire(AcquireOptions{
			Mode: "disk", Source: *sourceFlag, OutPath: diskOut,
			BlockSize: bs, MaxBytes: maxBytes, SkipErrors: *skipErrFlag, Compress: *compressFlag, Verify: *verifyFlag,
			CaseID: *caseIDFlag, EvidenceID: *evidenceIDFlag, Examiner: *examinerFlag, Description: *descFlag,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Disk acquisition failed: %v\n", err)
		}

		fmt.Fprintf(os.Stderr, "\n[*] Phase 2/2 — Memory acquisition -> %s\n", memOut)
		if err := runAcquire(AcquireOptions{
			Mode: "mem", Source: *memSourceFlag, OutPath: memOut,
			BlockSize: bs, MaxBytes: maxBytes, SkipErrors: *skipErrFlag, Compress: *compressFlag, Verify: *verifyFlag,
			CaseID: *caseIDFlag, EvidenceID: *evidenceIDFlag, Examiner: *examinerFlag, Description: *descFlag,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Memory acquisition failed: %v\n", err)
			os.Exit(1)
		}
		return
	}

	outPath := *outFlag
	if *compressFlag && !strings.HasSuffix(strings.ToLower(outPath), ".gz") {
		outPath += ".gz"
	}
	if err := runAcquire(AcquireOptions{
		Mode: mode, Source: *sourceFlag, OutPath: outPath,
		BlockSize: bs, MaxBytes: maxBytes, SkipErrors: *skipErrFlag, Compress: *compressFlag, Verify: *verifyFlag,
		CaseID: *caseIDFlag, EvidenceID: *evidenceIDFlag, Examiner: *examinerFlag, Description: *descFlag,
	}); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Acquisition failed: %v\n", err)
		os.Exit(1)
	}
}

func runAcquire(opts AcquireOptions) error {
	var (
		manifest *AcquireManifest
		err      error
	)
	if opts.Mode == "disk" {
		manifest, err = acquireDisk(opts)
	} else {
		manifest, err = acquireMemory(opts)
	}
	if err != nil {
		return err
	}
	mPath := opts.OutPath + ".manifest.json"
	if err := writeManifest(mPath, manifest); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Warning: could not write manifest %s: %v\n", mPath, err)
	} else {
		fmt.Fprintf(os.Stderr, "[+] Manifest written : %s\n", mPath)
	}
	fmt.Fprintf(os.Stderr, "[+] Bytes written    : %s (%d bytes)\n", humanBytes(manifest.BytesWritten), manifest.BytesWritten)
	fmt.Fprintf(os.Stderr, "[+] Raw SHA-256      : %s\n", manifest.RawSHA256)
	fmt.Fprintf(os.Stderr, "[+] Raw MD5          : %s\n", manifest.RawMD5)
	if manifest.BadBlocks > 0 {
		fmt.Fprintf(os.Stderr, "[!] Bad blocks (0x00): %d\n", manifest.BadBlocks)
	}
	return nil
}

// streamCopyWithHashes streams from r to outPath while computing MD5, SHA-1, and SHA-256 on the raw bytes.
func streamCopyWithHashes(r io.Reader, sourceDesc string, opts AcquireOptions, expectedSize int64, notes string) (*AcquireManifest, error) {
	if strings.ContainsAny(opts.OutPath, "\x00\r\n") {
		return nil, fmt.Errorf("invalid output path (control characters are not allowed)")
	}
	if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0o755); err != nil && filepath.Dir(opts.OutPath) != "." {
		return nil, err
	}
	f, err := os.OpenFile(opts.OutPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, fmt.Errorf("cannot create output file %s: %w", opts.OutPath, err)
	}
	defer f.Close()

	var (
		gz     *gzip.Writer
		dst    io.Writer = f
	)
	if opts.Compress {
		gz = gzip.NewWriter(f)
		dst = gz
	}

	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()
	mw := io.MultiWriter(dst, hMD5, hSHA1, hSHA256)

	buf := make([]byte, opts.BlockSize)
	zeroBuf := make([]byte, opts.BlockSize)
	start := time.Now().UTC()
	lastLog := start
	var total int64
	var badBlocks int64
	var badOffsets []string

	for {
		toRead := len(buf)
		if opts.MaxBytes > 0 {
			rem := opts.MaxBytes - total
			if rem <= 0 {
				break
			}
			if rem < int64(toRead) {
				toRead = int(rem)
			}
		}
		n, rerr := r.Read(buf[:toRead])
		if n > 0 {
			if _, werr := mw.Write(buf[:n]); werr != nil {
				return nil, fmt.Errorf("write error at offset %d: %w", total, werr)
			}
			total += int64(n)
		}
		if rerr != nil {
			if rerr == io.EOF {
				break
			}
			if opts.SkipErrors {
				badBlocks++
				if len(badOffsets) < 1024 {
					badOffsets = append(badOffsets, fmt.Sprintf("0x%x", total))
				}
				// Zero-fill failed block so forensic sector/page offsets remain aligned
				if seeker, ok := r.(io.Seeker); ok {
					if _, serr := seeker.Seek(int64(toRead), io.SeekCurrent); serr != nil {
						break
					}
					if _, werr := mw.Write(zeroBuf[:toRead]); werr != nil {
						return nil, werr
					}
					total += int64(toRead)
					continue
				}
				break
			}
			return nil, fmt.Errorf("read error at offset %d: %w", total, rerr)
		}
		if time.Since(lastLog) >= 250*time.Millisecond {
			elapsed := time.Since(start).Seconds()
			mbps := (float64(total) / (1024 * 1024)) / maxFloat(elapsed, 0.001)
			if opts.OnProgress != nil {
				opts.OnProgress(total, expectedSize, mbps)
			}
			if time.Since(lastLog) >= time.Second {
				if expectedSize > 0 {
					pct := float64(total) * 100.0 / float64(expectedSize)
					fmt.Fprintf(os.Stderr, "\r[*] %s / %s (%.1f%%) · %.1f MB/s   ", humanBytes(total), humanBytes(expectedSize), pct, mbps)
				} else {
					fmt.Fprintf(os.Stderr, "\r[*] %s acquired · %.1f MB/s   ", humanBytes(total), mbps)
				}
				lastLog = time.Now()
			}
		}
	}
	if opts.OnProgress != nil {
		elapsed := time.Since(start).Seconds()
		mbps := (float64(total) / (1024 * 1024)) / maxFloat(elapsed, 0.001)
		opts.OnProgress(total, expectedSize, mbps)
	}
	fmt.Fprintf(os.Stderr, "\r[*] Completed: %s in %.2fs                    \n", humanBytes(total), time.Since(start).Seconds())

	if gz != nil {
		if err := gz.Close(); err != nil {
			return nil, err
		}
	}
	if err := f.Sync(); err != nil {
		return nil, err
	}
	if err := f.Close(); err != nil {
		return nil, err
	}

	rawMD5 := hexSum(hMD5)
	rawSHA1 := hexSum(hSHA1)
	rawSHA256 := hexSum(hSHA256)
	end := time.Now().UTC()
	host, _ := os.Hostname()

	manifest := &AcquireManifest{
		Standard:         "ISO/IEC 27037 & NIST SP 800-86",
		Tool:             "SandAcquire",
		Version:          appVersion,
		Mode:             opts.Mode,
		CaseID:           opts.CaseID,
		EvidenceID:       opts.EvidenceID,
		Examiner:         opts.Examiner,
		Description:      opts.Description,
		OS:               runtime.GOOS,
		Arch:             runtime.GOARCH,
		Hostname:         host,
		Source:           sourceDesc,
		OutputFile:       opts.OutPath,
		Compressed:       opts.Compress,
		StartedUTC:       start.Format(time.RFC3339),
		FinishedUTC:      end.Format(time.RFC3339),
		DurationSec:      end.Sub(start).Seconds(),
		BytesWritten:     total,
		BlockSize:        opts.BlockSize,
		BadBlocks:        badBlocks,
		BadSectorOffsets: badOffsets,
		RawMD5:           rawMD5,
		RawSHA1:          rawSHA1,
		RawSHA256:        rawSHA256,
		Notes:            notes,
	}

	// ISO/IEC 27037 independent post-write verification pass (re-read from disk & compare digests)
	if opts.Verify {
		fmt.Fprintf(os.Stderr, "[*] Verifying written image integrity from disk...\n")
		vMD5, vSHA1, vSHA256, archSHA256, verr := verifyWrittenImage(opts.OutPath, opts.Compress)
		if verr != nil {
			return nil, fmt.Errorf("post-acquisition verification failed: %w", verr)
		}
		manifest.VerifiedMD5 = vMD5
		manifest.VerifiedSHA1 = vSHA1
		manifest.VerifiedSHA256 = vSHA256
		manifest.ArchiveSHA256 = archSHA256
		manifest.VerifiedUTC = time.Now().UTC().Format(time.RFC3339)
		if vMD5 != rawMD5 || vSHA1 != rawSHA1 || vSHA256 != rawSHA256 {
			return nil, fmt.Errorf("FORENSIC INTEGRITY MISMATCH: acquired SHA-256 (%s) != verified on-disk SHA-256 (%s)", rawSHA256, vSHA256)
		}
		manifest.Verified = true
		fmt.Fprintf(os.Stderr, "[+] Verification PASSED (MD5/SHA-1/SHA-256 bit-for-bit match)\n")
	}

	// Lock acquired evidence file read-only (0400) to prevent accidental post-acquisition mutation
	if err := os.Chmod(opts.OutPath, 0o400); err == nil {
		manifest.ReadOnlyLocked = true
	}

	return manifest, nil
}

func verifyWrittenImage(path string, compressed bool) (md5Hex, sha1Hex, sha256Hex, archiveSHA256 string, err error) {
	f, err := os.Open(path)
	if err != nil {
		return "", "", "", "", err
	}
	defer f.Close()

	hMD5 := md5.New()
	hSHA1 := sha1.New()
	hSHA256 := sha256.New()

	var reader io.Reader = f
	var hArch hash.Hash
	if compressed {
		hArch = sha256.New()
		tee := io.TeeReader(f, hArch)
		gzr, gerr := gzip.NewReader(tee)
		if gerr != nil {
			return "", "", "", "", gerr
		}
		defer gzr.Close()
		reader = gzr
	}
	if _, err := io.Copy(io.MultiWriter(hMD5, hSHA1, hSHA256), reader); err != nil {
		return "", "", "", "", err
	}
	if hArch != nil {
		archiveSHA256 = hexSum(hArch)
	}
	return hexSum(hMD5), hexSum(hSHA1), hexSum(hSHA256), archiveSHA256, nil
}

func hexSum(h hash.Hash) string {
	return hex.EncodeToString(h.Sum(nil))
}

func writeManifest(path string, m *AcquireManifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(path, data, 0o400); err != nil {
		return err
	}
	// Write standard sha256sum sidecar (<image>.sha256)
	base := filepath.Base(m.OutputFile)
	sumVal := m.RawSHA256
	if m.Compressed && m.ArchiveSHA256 != "" {
		sumVal = m.ArchiveSHA256
	}
	_ = os.WriteFile(m.OutputFile+".sha256", []byte(fmt.Sprintf("%s  %s\n", sumVal, base)), 0o400)

	// Write human-readable ISO/IEC 27037 chain-of-custody audit certificate (<image>.audit.txt)
	audit := fmt.Sprintf(
		"=== SANDACQUIRE FORENSIC ACQUISITION CERTIFICATE ===\n"+
			"Standard        : %s\n"+
			"Tool / Version  : %s v%s (%s/%s)\n"+
			"Hostname        : %s\n"+
			"Case ID         : %s\n"+
			"Evidence ID     : %s\n"+
			"Examiner        : %s\n"+
			"Description     : %s\n"+
			"Source          : %s\n"+
			"Output File     : %s (Read-Only Locked: %v)\n"+
			"Started (UTC)   : %s\n"+
			"Finished (UTC)  : %s (%.2fs)\n"+
			"Bytes Acquired  : %d (%s)\n"+
			"Bad Blocks (00) : %d\n"+
			"Raw MD5         : %s\n"+
			"Raw SHA-1       : %s\n"+
			"Raw SHA-256     : %s\n"+
			"Verified On-Disk: %v (%s)\n",
		m.Standard, m.Tool, m.Version, m.OS, m.Arch, m.Hostname,
		m.CaseID, m.EvidenceID, m.Examiner, m.Description,
		m.Source, m.OutputFile, m.ReadOnlyLocked,
		m.StartedUTC, m.FinishedUTC, m.DurationSec,
		m.BytesWritten, humanBytes(m.BytesWritten), m.BadBlocks,
		m.RawMD5, m.RawSHA1, m.RawSHA256, m.Verified, m.VerifiedUTC,
	)
	_ = os.WriteFile(m.OutputFile+".audit.txt", []byte(audit), 0o400)
	return nil
}

func printDeviceTable(disks, mems []DeviceInfo) {
	fmt.Printf("SandAcquire v%s (%s/%s)\n\n", appVersion, runtime.GOOS, runtime.GOARCH)
	fmt.Println("=== Disk & Partition Sources ===")
	if len(disks) == 0 {
		fmt.Println("  (none detected — try running with Administrator / root privileges)")
	}
	for _, d := range disks {
		sz := "unknown"
		if d.SizeBytes > 0 {
			sz = humanBytes(d.SizeBytes)
		}
		rd := "NO-PERM"
		if d.Readable {
			rd = "READABLE"
		}
		fmt.Printf("  %-9s %-38s %-11s %-9s %s\n", d.Kind, d.Path, sz, rd, d.Label)
	}
	fmt.Println("\n=== Memory Sources ===")
	if len(mems) == 0 {
		fmt.Println("  (none detected)")
	}
	for _, m := range mems {
		sz := "dynamic"
		if m.SizeBytes > 0 {
			sz = humanBytes(m.SizeBytes)
		}
		rd := "NO-PERM"
		if m.Readable {
			rd = "READABLE"
		}
		fmt.Printf("  %-9s %-38s %-11s %-9s %s\n", m.Kind, m.Path, sz, rd, m.Label)
	}
}

func humanBytes(b int64) string {
	const unit = 1024
	if b < unit {
		return fmt.Sprintf("%d B", b)
	}
	div, exp := int64(unit), 0
	for n := b / unit; n >= unit; n /= unit {
		div *= unit
		exp++
	}
	return fmt.Sprintf("%.2f %ciB", float64(b)/float64(div), "KMGTPE"[exp])
}

func maxFloat(a, b float64) float64 {
	if a > b {
		return a
	}
	return b
}
