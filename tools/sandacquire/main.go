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

const appVersion = "2.2.0"

// DeviceInfo describes a discoverable disk, partition, or memory source.
type DeviceInfo struct {
	Kind      string `json:"kind"` // disk | partition | memory | process
	Path      string `json:"path"`
	SizeBytes int64  `json:"size_bytes"`
	Label     string `json:"label"`
	Readable  bool   `json:"readable"`
}

// AcquireManifest records forensic chain-of-custody metadata alongside the image.
type AcquireManifest struct {
	Tool            string `json:"tool"`
	Version         string `json:"version"`
	Mode            string `json:"mode"`
	OS              string `json:"os"`
	Arch            string `json:"arch"`
	Hostname        string `json:"hostname"`
	Source          string `json:"source"`
	OutputFile      string `json:"output_file"`
	Compressed      bool   `json:"compressed"`
	StartedUTC      string `json:"started_utc"`
	FinishedUTC     string `json:"finished_utc"`
	DurationSec     float64 `json:"duration_sec"`
	BytesWritten    int64  `json:"bytes_written"`
	BlockSize       int    `json:"block_size"`
	BadBlocks       int64  `json:"bad_blocks_zero_filled"`
	RawMD5          string `json:"raw_md5"`
	RawSHA1         string `json:"raw_sha1"`
	RawSHA256       string `json:"raw_sha256"`
	Notes           string `json:"notes,omitempty"`
}

// AcquireOptions holds user CLI or Desktop GUI acquisition parameters.
type AcquireOptions struct {
	Mode       string
	Source     string
	OutPath    string
	BlockSize  int
	MaxBytes   int64
	SkipErrors bool
	Compress   bool
	OnProgress func(written, expected int64, mbps float64)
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
	enrollTokenFlag := flag.String("enroll-token", "", "Short Wazuh-style enrollment token from SandAnalyze (auto-fetches AES-256-GCM key & TLS pin)")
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
			BlockSize: bs, MaxBytes: maxBytes, SkipErrors: *skipErrFlag, Compress: *compressFlag,
		}); err != nil {
			fmt.Fprintf(os.Stderr, "[!] Disk acquisition failed: %v\n", err)
		}

		fmt.Fprintf(os.Stderr, "\n[*] Phase 2/2 — Memory acquisition -> %s\n", memOut)
		if err := runAcquire(AcquireOptions{
			Mode: "mem", Source: *memSourceFlag, OutPath: memOut,
			BlockSize: bs, MaxBytes: maxBytes, SkipErrors: *skipErrFlag, Compress: *compressFlag,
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
		BlockSize: bs, MaxBytes: maxBytes, SkipErrors: *skipErrFlag, Compress: *compressFlag,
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
	_ = f.Sync()

	end := time.Now().UTC()
	host, _ := os.Hostname()
	return &AcquireManifest{
		Tool:         "SandAcquire",
		Version:      appVersion,
		Mode:         opts.Mode,
		OS:           runtime.GOOS,
		Arch:         runtime.GOARCH,
		Hostname:     host,
		Source:       sourceDesc,
		OutputFile:   opts.OutPath,
		Compressed:   opts.Compress,
		StartedUTC:   start.Format(time.RFC3339),
		FinishedUTC:  end.Format(time.RFC3339),
		DurationSec:  end.Sub(start).Seconds(),
		BytesWritten: total,
		BlockSize:    opts.BlockSize,
		BadBlocks:    badBlocks,
		RawMD5:       hexSum(hMD5),
		RawSHA1:      hexSum(hSHA1),
		RawSHA256:    hexSum(hSHA256),
		Notes:        notes,
	}, nil
}

func hexSum(h hash.Hash) string {
	return hex.EncodeToString(h.Sum(nil))
}

func writeManifest(path string, m *AcquireManifest) error {
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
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
