package main

import (
	"context"
	"crypto/rand"
	"crypto/subtle"
	_ "embed"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"
)

//go:embed ui.html
var embeddedUIHTML string

type acquireJobState struct {
	Status        string           `json:"status"` // idle | running | done | error
	Mode          string           `json:"mode"`
	Source        string           `json:"source"`
	OutPath       string           `json:"out_path"`
	BytesWritten  int64            `json:"bytes_written"`
	ExpectedBytes int64            `json:"expected_bytes"`
	Percent       float64          `json:"percent"`
	SpeedMBps     float64          `json:"speed_mbps"`
	Manifest      *AcquireManifest `json:"manifest,omitempty"`
	ManifestPath  string           `json:"manifest_path,omitempty"`
	Error         string           `json:"error,omitempty"`
	StartedAt     string           `json:"started_at,omitempty"`
	FinishedAt    string           `json:"finished_at,omitempty"`
}

type jobRunner struct {
	mu    sync.RWMutex
	state acquireJobState
}

var globalJob = &jobRunner{
	state: acquireJobState{Status: "idle"},
}

func (j *jobRunner) Get() acquireJobState {
	j.mu.RLock()
	defer j.mu.RUnlock()
	return j.state
}

type acquireReq struct {
	Mode       string `json:"mode"`
	Source     string `json:"source"`
	MemSource  string `json:"mem_source"`
	OutPath    string `json:"out_path"`
	MaxMB      int64  `json:"max_mb"`
	BlockSize  int    `json:"block_size"`
	SkipErrors bool   `json:"skip_errors"`
	Compress   bool   `json:"compress"`
}

// uiToken authorises the embedded desktop UI for this process run. The UI drives acquisition
// as root/SU, so every /api call must present it in a header (never a cookie or query string):
// a cross-site page cannot add custom headers without a CORS preflight, which is never answered.
var uiToken string

func newUIToken() string {
	raw := make([]byte, 32)
	if _, err := rand.Read(raw); err != nil {
		panic("sandacquire: no secure random source: " + err.Error())
	}
	return hex.EncodeToString(raw)
}

func cspNonce() string {
	raw := make([]byte, 16)
	_, _ = rand.Read(raw)
	return base64.RawURLEncoding.EncodeToString(raw)
}

func isLoopbackHost(host string) bool {
	if strings.EqualFold(host, "localhost") {
		return true
	}
	ip := net.ParseIP(host)
	return ip != nil && ip.IsLoopback()
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func startDesktopUI(listenAddr string, openBrowser bool) error {
	// Loopback only: the token alone must never travel over a network interface.
	if host, _, err := net.SplitHostPort(listenAddr); err != nil || !isLoopbackHost(host) {
		return fmt.Errorf("refusing to serve the UI on %q: use a loopback address such as 127.0.0.1:8765 (forward the port with adb or SSH for remote access)", listenAddr)
	}
	ln, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return fmt.Errorf("cannot bind %s: %w", listenAddr, err)
	}
	uiToken = newUIToken()
	// The token travels in the URL fragment, which browsers never send to the server.
	url := fmt.Sprintf("http://%s/#token=%s", ln.Addr().String(), uiToken)
	allowedHosts := map[string]bool{ln.Addr().String(): true}
	if _, port, err := net.SplitHostPort(ln.Addr().String()); err == nil {
		allowedHosts["localhost:"+port] = true
	}

	// Background GitHub update check so UI opens instantaneously
	go globalUpdater.Check(true)

	mux := http.NewServeMux()
	var srv *http.Server

	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/" {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("X-Frame-Options", "DENY")
		w.Header().Set("Referrer-Policy", "no-referrer")
		w.Header().Set("Content-Security-Policy",
			"default-src 'none'; script-src 'nonce-"+cspNonce()+"'; style-src 'unsafe-inline'; connect-src 'self'; "+
				"img-src data:; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
		_, _ = w.Write([]byte(strings.ReplaceAll(embeddedUIHTML, "__CSP_NONCE__", cspNonce())))
	})

	mux.HandleFunc("/api/info", func(w http.ResponseWriter, r *http.Request) {
		host, _ := os.Hostname()
		cwd, _ := os.Getwd()
		writeJSON(w, 200, map[string]any{
			"tool":     "SandAcquire",
			"version":  appVersion,
			"os":       runtime.GOOS,
			"arch":     runtime.GOARCH,
			"hostname": host,
			"cwd":      cwd,
			"url":      url,
			"job":      globalJob.Get(),
			"update":   globalUpdater.GetStatus(),
			"peer":     globalPeer.Info(),
		})
	})

	mux.HandleFunc("/api/peer/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, globalPeer.Info())
	})

	mux.HandleFunc("/api/peer/start", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ListenAddr string `json:"listen_addr"`
			KeyHex     string `json:"key_hex"`
			AllowedIPs string `json:"allowed_ips"`
			IdleTTLMin int    `json:"idle_ttl_min"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		info, err := globalPeer.Start(req.ListenAddr, req.KeyHex, req.AllowedIPs, req.IdleTTLMin)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, info)
	})

	mux.HandleFunc("/api/peer/stop", func(w http.ResponseWriter, r *http.Request) {
		globalPeer.Stop()
		writeJSON(w, 200, globalPeer.Info())
	})

	mux.HandleFunc("/api/peer/enroll", func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ServerURL string `json:"server_url"`
			Token     string `json:"token"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "Invalid JSON"})
			return
		}
		creds, err := startReverseEnrollAsync(req.ServerURL, req.Token)
		if err != nil {
			writeJSON(w, 400, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{
			"ok":            true,
			"agent_id":      creds.AgentID,
			"server_url":    creds.ServerURL,
			"server_tls_fp": creds.ServerTLSFP,
			"enrolled_utc":  creds.EnrolledUTC,
		})
	})

	mux.HandleFunc("/api/peer/enroll/status", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, getReverseStatus())
	})

	mux.HandleFunc("/api/devices", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]any{
			"disks":  listDiskSources(),
			"memory": listMemorySources(),
		})
	})

	mux.HandleFunc("/api/job", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, globalJob.Get())
	})

	mux.HandleFunc("/api/acquire", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			writeJSON(w, 405, map[string]string{"error": "POST required"})
			return
		}
		var req acquireReq
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			writeJSON(w, 400, map[string]string{"error": "Invalid JSON body"})
			return
		}
		st, code, errMsg := startAcquireJob(req)
		if errMsg != "" {
			writeJSON(w, code, map[string]string{"error": errMsg})
			return
		}
		writeJSON(w, code, st)
	})

	mux.HandleFunc("/api/update", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, globalUpdater.GetStatus())
	})

	mux.HandleFunc("/api/update/check", func(w http.ResponseWriter, r *http.Request) {
		st := globalUpdater.Check(true)
		writeJSON(w, 200, st)
	})

	mux.HandleFunc("/api/quit", func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, map[string]bool{"ok": true})
		go func() {
			time.Sleep(250 * time.Millisecond)
			if srv != nil {
				_ = srv.Shutdown(context.Background())
			}
		}()
	})

	srv = &http.Server{
		ReadHeaderTimeout: 5 * time.Second,
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if strings.HasPrefix(r.URL.Path, "/api/") {
				// Exact Host match defeats DNS rebinding; the token defeats cross-site requests.
				if !allowedHosts[r.Host] {
					http.Error(w, "forbidden host", http.StatusForbidden)
					return
				}
				if subtle.ConstantTimeCompare([]byte(r.Header.Get("X-SandAcquire-Token")), []byte(uiToken)) != 1 {
					writeJSON(w, http.StatusForbidden, map[string]string{
						"error": "missing or invalid UI token: open the UI with the address printed in the terminal",
					})
					return
				}
				if origin := r.Header.Get("Origin"); origin != "" && origin != "http://"+r.Host {
					http.Error(w, "cross-origin request refused", http.StatusForbidden)
					return
				}
				if r.Header.Get("Sec-Fetch-Site") == "cross-site" {
					http.Error(w, "cross-site request refused", http.StatusForbidden)
					return
				}
				r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
			}
			mux.ServeHTTP(w, r)
		}),
	}
	fmt.Fprintf(os.Stderr, "[+] SandAcquire v%s Desktop UI listening on %s\n", appVersion, url)
	if openBrowser {
		go openDesktopWindow(url)
	}
	if err := srv.Serve(ln); err != nil && err != http.ErrServerClosed {
		return err
	}
	return nil
}

func startAcquireJob(req acquireReq) (acquireJobState, int, string) {
	mode := strings.ToLower(strings.TrimSpace(req.Mode))
	if mode != "disk" && mode != "mem" && mode != "both" {
		return acquireJobState{}, 400, "mode must be disk, mem, or both"
	}
	outPath := strings.TrimSpace(req.OutPath)
	if outPath == "" {
		cwd, _ := os.Getwd()
		ts := time.Now().UTC().Format("20060102_150405Z")
		if mode == "both" {
			outPath = filepath.Join(cwd, "sandacquire_"+ts)
		} else {
			outPath = filepath.Join(cwd, fmt.Sprintf("%s_%s.raw", mode, ts))
		}
	}
	if req.Compress && mode != "both" && !strings.HasSuffix(strings.ToLower(outPath), ".gz") {
		outPath += ".gz"
	}
	bs := req.BlockSize
	if bs < 512 {
		bs = 1024 * 1024
	}

	globalJob.mu.Lock()
	if globalJob.state.Status == "running" {
		globalJob.mu.Unlock()
		return acquireJobState{}, 409, "An acquisition job is already running"
	}
	globalJob.state = acquireJobState{
		Status:    "running",
		Mode:      mode,
		Source:    req.Source,
		OutPath:   outPath,
		StartedAt: time.Now().UTC().Format(time.RFC3339),
	}
	globalJob.mu.Unlock()

	go func() {
		onProg := func(written, expected int64, mbps float64) {
			pct := 0.0
			if expected > 0 {
				pct = float64(written) * 100.0 / float64(expected)
				if pct > 100 {
					pct = 100
				}
			} else if req.MaxMB > 0 {
				pct = float64(written) * 100.0 / float64(req.MaxMB*1024*1024)
				if pct > 100 {
					pct = 100
				}
			}
			globalJob.mu.Lock()
			globalJob.state.BytesWritten = written
			globalJob.state.ExpectedBytes = expected
			globalJob.state.Percent = pct
			globalJob.state.SpeedMBps = mbps
			globalJob.mu.Unlock()
		}

		opts := AcquireOptions{
			Mode:       mode,
			Source:     req.Source,
			OutPath:    outPath,
			BlockSize:  bs,
			MaxBytes:   req.MaxMB * 1024 * 1024,
			SkipErrors: req.SkipErrors,
			Compress:   req.Compress,
			Verify:     true,
			OnProgress: onProg,
		}

		var (
			manifest *AcquireManifest
			aerr     error
			mPath    string
		)
		if mode == "disk" {
			manifest, aerr = acquireDisk(opts)
			if aerr == nil {
				mPath = outPath + ".manifest.json"
				_ = writeManifest(mPath, manifest)
			}
		} else if mode == "mem" {
			manifest, aerr = acquireMemory(opts)
			if aerr == nil {
				mPath = outPath + ".manifest.json"
				_ = writeManifest(mPath, manifest)
			}
		} else {
			if err := os.MkdirAll(outPath, 0o755); err != nil {
				aerr = err
			} else {
				ts := time.Now().UTC().Format("20060102_150405Z")
				dOut := filepath.Join(outPath, fmt.Sprintf("disk_%s.raw", ts))
				mOut := filepath.Join(outPath, fmt.Sprintf("memory_%s.raw", ts))
				if req.Compress {
					dOut += ".gz"
					mOut += ".gz"
				}
				dOpts := opts
				dOpts.Mode = "disk"
				dOpts.OutPath = dOut
				dm, derr := acquireDisk(dOpts)
				if derr == nil {
					_ = writeManifest(dOut+".manifest.json", dm)
				}
				mOpts := opts
				mOpts.Mode = "mem"
				mOpts.Source = req.MemSource
				if mOpts.Source == "" {
					mOpts.Source = "auto"
				}
				mOpts.OutPath = mOut
				mm, merr := acquireMemory(mOpts)
				if merr == nil {
					mPath = mOut + ".manifest.json"
					_ = writeManifest(mPath, mm)
					manifest = mm
				} else if derr == nil {
					mPath = dOut + ".manifest.json"
					manifest = dm
				} else {
					aerr = fmt.Errorf("disk: %v | mem: %v", derr, merr)
				}
			}
		}

		globalJob.mu.Lock()
		globalJob.state.FinishedAt = time.Now().UTC().Format(time.RFC3339)
		if aerr != nil {
			globalJob.state.Status = "error"
			globalJob.state.Error = aerr.Error()
		} else {
			globalJob.state.Status = "done"
			globalJob.state.Percent = 100
			globalJob.state.Manifest = manifest
			globalJob.state.ManifestPath = mPath
			if manifest != nil {
				globalJob.state.BytesWritten = manifest.BytesWritten
			}
		}
		globalJob.mu.Unlock()
	}()

	return globalJob.Get(), 202, ""
}

// openDesktopWindow launches a frameless app window (Edge/Chrome --app=) when available,
// falling back to the OS default browser.
func openDesktopWindow(url string) {
	time.Sleep(220 * time.Millisecond)
	switch runtime.GOOS {
	case "darwin":
		for _, app := range []string{
			"/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
			"/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
			"/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
		} {
			if _, err := os.Stat(app); err == nil {
				_ = exec.Command(app, "--app="+url, "--window-size=1140,760").Start()
				return
			}
		}
		_ = exec.Command("open", url).Start()
	case "windows":
		for _, bin := range []string{"msedge", "chrome"} {
			if p, err := exec.LookPath(bin); err == nil {
				_ = exec.Command(p, "--app="+url, "--window-size=1140,760").Start()
				return
			}
		}
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", url).Start()
	default:
		if p, err := exec.LookPath("xdg-open"); err == nil {
			_ = exec.Command(p, url).Start()
		}
	}
}
