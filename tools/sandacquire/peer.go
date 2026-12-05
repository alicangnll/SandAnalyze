package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

const (
	peerAAD         = "sandacquire-peer-v1"
	maxAuthFailures = 5
	authLockoutDur  = 5 * time.Minute
)

// PeerInfo holds runtime pairing credentials & status for the TLS + AES-256-GCM peer server.
type PeerInfo struct {
	Running    bool   `json:"running"`
	ListenAddr string `json:"listen_addr"`
	URL        string `json:"url"`
	KeyHex     string `json:"key_hex"`
	TLSFP      string `json:"tls_fingerprint"`
	AllowedIPs string `json:"allowed_ips,omitempty"`
	IdleTTLMin int    `json:"idle_ttl_min,omitempty"`
	Hostname   string `json:"hostname"`
	OS         string `json:"os"`
	Arch       string `json:"arch"`
	Version    string `json:"version"`
}

type authFailState struct {
	count       int
	lockedUntil time.Time
}

type peerServer struct {
	mu           sync.RWMutex
	running      bool
	srv          *http.Server
	key          []byte
	info         PeerInfo
	allowedIPs   []net.IP
	allowedCIDRs []*net.IPNet
	authFails    map[string]*authFailState
	lastActivity time.Time
	stopCh       chan struct{}
}

var globalPeer = &peerServer{
	authFails: map[string]*authFailState{},
}

func parseAllowlist(spec string) ([]net.IP, []*net.IPNet, error) {
	var ips []net.IP
	var cidrs []*net.IPNet
	for _, raw := range strings.Split(spec, ",") {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		if strings.Contains(s, "/") {
			_, ipnet, err := net.ParseCIDR(s)
			if err != nil {
				return nil, nil, fmt.Errorf("invalid CIDR %q: %w", s, err)
			}
			cidrs = append(cidrs, ipnet)
		} else {
			ip := net.ParseIP(s)
			if ip == nil {
				return nil, nil, fmt.Errorf("invalid IP %q", s)
			}
			ips = append(ips, ip)
		}
	}
	return ips, cidrs, nil
}

func clientIPFromAddr(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return strings.TrimSpace(remoteAddr)
	}
	return host
}

func (p *peerServer) checkIPAllowed(remoteAddr string) bool {
	p.mu.RLock()
	ips := p.allowedIPs
	cidrs := p.allowedCIDRs
	p.mu.RUnlock()
	if len(ips) == 0 && len(cidrs) == 0 {
		return true
	}
	ip := net.ParseIP(clientIPFromAddr(remoteAddr))
	if ip == nil {
		return false
	}
	for _, a := range ips {
		if a.Equal(ip) {
			return true
		}
	}
	for _, c := range cidrs {
		if c.Contains(ip) {
			return true
		}
	}
	return false
}

func (p *peerServer) isIPLocked(remoteAddr string) bool {
	ip := clientIPFromAddr(remoteAddr)
	p.mu.RLock()
	st := p.authFails[ip]
	p.mu.RUnlock()
	return st != nil && time.Now().Before(st.lockedUntil)
}

func (p *peerServer) recordAuthFailure(remoteAddr string) {
	ip := clientIPFromAddr(remoteAddr)
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.authFails == nil {
		p.authFails = map[string]*authFailState{}
	}
	if len(p.authFails) > 10000 { // bounded memory under distributed guessing
		p.authFails = map[string]*authFailState{}
	}
	st := p.authFails[ip]
	if st == nil {
		st = &authFailState{}
		p.authFails[ip] = st
	}
	st.count++
	if st.count >= maxAuthFailures {
		st.lockedUntil = time.Now().Add(authLockoutDur)
		st.count = 0
	}
}

func (p *peerServer) recordAuthSuccess(remoteAddr string) {
	ip := clientIPFromAddr(remoteAddr)
	p.mu.Lock()
	delete(p.authFails, ip)
	p.lastActivity = time.Now()
	p.mu.Unlock()
}

func (p *peerServer) guard(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !p.checkIPAllowed(r.RemoteAddr) {
			http.Error(w, "forbidden: IP not in allowlist", http.StatusForbidden)
			return
		}
		if p.isIPLocked(r.RemoteAddr) {
			http.Error(w, "too many failed auth attempts; locked temporarily", http.StatusTooManyRequests)
			return
		}
		next(w, r)
	}
}

func (p *peerServer) Info() PeerInfo {
	p.mu.RLock()
	defer p.mu.RUnlock()
	return p.info
}

// generateSelfSignedTLS creates an in-memory ECDSA P-256 TLS certificate and returns it + its SHA-256 fingerprint.
func generateSelfSignedTLS() (tls.Certificate, string, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	host, _ := os.Hostname()

	ips := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	if addrs, err := net.InterfaceAddrs(); err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					ips = append(ips, ip4)
				}
			}
		}
	}

	tmpl := x509.Certificate{
		SerialNumber: serial,
		Subject: pkix.Name{
			CommonName:   "SandAcquire-Peer-" + host,
			Organization: []string{"SandAnalyze DFIR"},
		},
		NotBefore:             time.Now().Add(-5 * time.Minute),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost", host},
		IPAddresses:           ips,
	}
	der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	fp := sha256.Sum256(der)
	cert := tls.Certificate{
		Certificate: [][]byte{der},
		PrivateKey:  priv,
	}
	return cert, hex.EncodeToString(fp[:]), nil
}

func aesGCMEncrypt(key, plaintext []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err := io.ReadFull(rand.Reader, nonce); err != nil {
		return nil, err
	}
	ct := gcm.Seal(nil, nonce, plaintext, []byte(peerAAD))
	out := make([]byte, 0, len(nonce)+len(ct))
	out = append(out, nonce...)
	out = append(out, ct...)
	return out, nil
}

func aesGCMDecrypt(key, blob []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	ns := gcm.NonceSize()
	if len(blob) < ns+gcm.Overhead() {
		return nil, fmt.Errorf("ciphertext too short")
	}
	return gcm.Open(nil, blob[:ns], blob[ns:], []byte(peerAAD))
}

func (p *peerServer) decodeEncryptedJSON(r *http.Request, dst any) error {
	var env struct {
		Enc string `json:"enc"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, 4*1024*1024)).Decode(&env); err != nil {
		return err
	}
	raw, err := base64.StdEncoding.DecodeString(env.Enc)
	if err != nil {
		return err
	}
	plain, err := aesGCMDecrypt(p.key, raw)
	if err != nil {
		p.recordAuthFailure(r.RemoteAddr)
		return fmt.Errorf("AES-256-GCM authentication failed")
	}
	p.recordAuthSuccess(r.RemoteAddr)
	if dst == nil || len(plain) == 0 {
		return nil
	}
	return json.Unmarshal(plain, dst)
}

func (p *peerServer) writeEncryptedJSON(w http.ResponseWriter, code int, v any) {
	plain, err := json.Marshal(v)
	if err != nil {
		http.Error(w, "marshal error", 500)
		return
	}
	blob, err := aesGCMEncrypt(p.key, plain)
	if err != nil {
		http.Error(w, "encrypt error", 500)
		return
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("X-SandAcquire-Cipher", "AES-256-GCM")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(map[string]string{
		"enc": base64.StdEncoding.EncodeToString(blob),
	})
}

func detectPreferredIP() string {
	addrs, err := net.InterfaceAddrs()
	if err == nil {
		for _, a := range addrs {
			if ipnet, ok := a.(*net.IPNet); ok && !ipnet.IP.IsLoopback() {
				if ip4 := ipnet.IP.To4(); ip4 != nil {
					return ip4.String()
				}
			}
		}
	}
	return "127.0.0.1"
}

func (p *peerServer) Start(listenAddr, keyHex, allowedSpec string, idleTTLMin int) (PeerInfo, error) {
	p.mu.Lock()
	if p.running {
		info := p.info
		p.mu.Unlock()
		return info, nil
	}
	p.mu.Unlock()

	ips, cidrs, err := parseAllowlist(allowedSpec)
	if err != nil {
		return PeerInfo{}, err
	}

	if strings.TrimSpace(listenAddr) == "" {
		listenAddr = "0.0.0.0:8766"
	}

	var key []byte
	if strings.TrimSpace(keyHex) != "" {
		dec, err := hex.DecodeString(strings.TrimSpace(keyHex))
		if err != nil || len(dec) != 32 {
			return PeerInfo{}, fmt.Errorf("peer key must be 64 hex chars (32 bytes / AES-256)")
		}
		key = dec
	} else {
		key = make([]byte, 32)
		if _, err := io.ReadFull(rand.Reader, key); err != nil {
			return PeerInfo{}, err
		}
		keyHex = hex.EncodeToString(key)
	}

	cert, fp, err := generateSelfSignedTLS()
	if err != nil {
		return PeerInfo{}, err
	}

	tlsCfg := &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{cert},
	}

	rawLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return PeerInfo{}, fmt.Errorf("cannot bind peer TLS listener %s: %w", listenAddr, err)
	}
	tlsLn := tls.NewListener(rawLn, tlsCfg)

	host, _ := os.Hostname()
	actualAddr := rawLn.Addr().String()
	_, port, _ := net.SplitHostPort(actualAddr)
	dispHost := detectPreferredIP()
	if strings.HasPrefix(listenAddr, "127.0.0.1") || strings.HasPrefix(listenAddr, "localhost") {
		dispHost = "127.0.0.1"
	}

	info := PeerInfo{
		Running:    true,
		ListenAddr: actualAddr,
		URL:        fmt.Sprintf("https://%s:%s", dispHost, port),
		KeyHex:     keyHex,
		TLSFP:      fp,
		AllowedIPs: strings.TrimSpace(allowedSpec),
		IdleTTLMin: idleTTLMin,
		Hostname:   host,
		OS:         runtime.GOOS,
		Arch:       runtime.GOARCH,
		Version:    appVersion,
	}

	mux := http.NewServeMux()
	stopCh := make(chan struct{})
	p.mu.Lock()
	p.key = key
	p.info = info
	p.allowedIPs = ips
	p.allowedCIDRs = cidrs
	p.authFails = map[string]*authFailState{}
	p.lastActivity = time.Now()
	p.stopCh = stopCh
	p.running = true
	p.mu.Unlock()

	p.registerRoutes(mux)

	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	p.mu.Lock()
	p.srv = srv
	p.mu.Unlock()

	if idleTTLMin > 0 {
		go func(ttl time.Duration, ch chan struct{}) {
			t := time.NewTicker(30 * time.Second)
			defer t.Stop()
			for {
				select {
				case <-ch:
					return
				case <-t.C:
					p.mu.RLock()
					idle := time.Since(p.lastActivity)
					running := p.running
					p.mu.RUnlock()
					if !running {
						return
					}
					if idle >= ttl {
						p.Stop()
						return
					}
				}
			}
		}(time.Duration(idleTTLMin)*time.Minute, stopCh)
	}

	go func() {
		_ = srv.Serve(tlsLn)
		p.mu.Lock()
		p.running = false
		p.info.Running = false
		p.mu.Unlock()
	}()

	return info, nil
}

func (p *peerServer) Stop() {
	p.mu.Lock()
	srv := p.srv
	ch := p.stopCh
	p.stopCh = nil
	p.running = false
	p.info.Running = false
	p.mu.Unlock()
	if ch != nil {
		close(ch)
	}
	if srv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = srv.Shutdown(ctx)
	}
}

func (p *peerServer) registerRoutes(mux *http.ServeMux) {
	mux.HandleFunc("/peer/v1/ping", p.guard(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "POST required", 405)
			return
		}
		if err := p.decodeEncryptedJSON(r, nil); err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		cwd, _ := os.Getwd()
		info := p.Info()
		p.writeEncryptedJSON(w, 200, map[string]any{
			"ok":         true,
			"tool":       "SandAcquire",
			"version":    appVersion,
			"hostname":   info.Hostname,
			"os":         runtime.GOOS,
			"arch":       runtime.GOARCH,
			"cwd":        cwd,
			"tls_fp":     info.TLSFP,
			"active_job": globalJob.Get(),
		})
	}))

	mux.HandleFunc("/peer/v1/devices", p.guard(func(w http.ResponseWriter, r *http.Request) {
		if err := p.decodeEncryptedJSON(r, nil); err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		p.writeEncryptedJSON(w, 200, map[string]any{
			"disks":  listDiskSources(),
			"memory": listMemorySources(),
		})
	}))

	mux.HandleFunc("/peer/v1/fs/list", p.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path string `json:"path"`
		}
		if err := p.decodeEncryptedJSON(r, &req); err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		dirPath := strings.TrimSpace(req.Path)
		if dirPath == "" {
			if cwd, err := os.Getwd(); err == nil {
				dirPath = cwd
			} else {
				dirPath = "/"
			}
		}
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			p.writeEncryptedJSON(w, 400, map[string]any{"ok": false, "error": err.Error(), "path": dirPath})
			return
		}
		type fsEntry struct {
			Name  string `json:"name"`
			Path  string `json:"path"`
			IsDir bool   `json:"is_dir"`
			Size  int64  `json:"size"`
			Mtime string `json:"mtime"`
			Mode  string `json:"mode"`
		}
		out := make([]fsEntry, 0, len(entries))
		for _, e := range entries {
			info, _ := e.Info()
			var sz int64
			var mt, mode string
			if info != nil {
				sz = info.Size()
				mt = info.ModTime().UTC().Format(time.RFC3339)
				mode = info.Mode().String()
			}
			out = append(out, fsEntry{
				Name:  e.Name(),
				Path:  filepath.Join(dirPath, e.Name()),
				IsDir: e.IsDir(),
				Size:  sz,
				Mtime: mt,
				Mode:  mode,
			})
		}
		sort.Slice(out, func(i, j int) bool {
			if out[i].IsDir != out[j].IsDir {
				return out[i].IsDir
			}
			return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
		})
		parent := filepath.Dir(dirPath)
		p.writeEncryptedJSON(w, 200, map[string]any{
			"ok":      true,
			"path":    dirPath,
			"parent":  parent,
			"entries": out,
		})
	}))

	// Local triage on endpoint without transferring multi-GB file over network
	mux.HandleFunc("/peer/v1/fs/inspect", p.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path string `json:"path"`
		}
		if err := p.decodeEncryptedJSON(r, &req); err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		res, err := inspectLocalFile(req.Path)
		if err != nil {
			p.writeEncryptedJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		p.writeEncryptedJSON(w, 200, res)
	}))

	// Encrypted framed streaming pull: [4B big-endian frame len][AES-256-GCM(nonce||ct||tag)]... [4B 0x00000000 EOF]
	mux.HandleFunc("/peer/v1/fs/pull", p.guard(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Path  string `json:"path"`
			MaxMB int64  `json:"max_mb"`
		}
		if err := p.decodeEncryptedJSON(r, &req); err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		f, err := os.Open(req.Path)
		if err != nil {
			p.writeEncryptedJSON(w, 400, map[string]any{"ok": false, "error": err.Error()})
			return
		}
		defer f.Close()

		w.Header().Set("Content-Type", "application/octet-stream")
		w.Header().Set("X-SandAcquire-Stream", "AES-256-GCM-FRAMED")
		w.Header().Set("X-SandAcquire-Filename", filepath.Base(req.Path))
		w.WriteHeader(200)

		buf := make([]byte, 512*1024)
		var sent int64
		maxBytes := req.MaxMB * 1024 * 1024
		var lenBuf [4]byte

		for {
			toRead := len(buf)
			if maxBytes > 0 {
				rem := maxBytes - sent
				if rem <= 0 {
					break
				}
				if rem < int64(toRead) {
					toRead = int(rem)
				}
			}
			n, rerr := f.Read(buf[:toRead])
			if n > 0 {
				enc, eerr := aesGCMEncrypt(p.key, buf[:n])
				if eerr != nil {
					return
				}
				binary.BigEndian.PutUint32(lenBuf[:], uint32(len(enc)))
				if _, werr := w.Write(lenBuf[:]); werr != nil {
					return
				}
				if _, werr := w.Write(enc); werr != nil {
					return
				}
				sent += int64(n)
			}
			if rerr != nil {
				break
			}
		}
		// EOF frame marker (0 length)
		binary.BigEndian.PutUint32(lenBuf[:], 0)
		_, _ = w.Write(lenBuf[:])
	}))

	mux.HandleFunc("/peer/v1/acquire", p.guard(func(w http.ResponseWriter, r *http.Request) {
		var req acquireReq
		if err := p.decodeEncryptedJSON(r, &req); err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		st, code, errMsg := startAcquireJob(req)
		if errMsg != "" {
			p.writeEncryptedJSON(w, code, map[string]any{"ok": false, "error": errMsg})
			return
		}
		p.writeEncryptedJSON(w, 202, map[string]any{"ok": true, "job": st})
	}))

	mux.HandleFunc("/peer/v1/job", p.guard(func(w http.ResponseWriter, r *http.Request) {
		if err := p.decodeEncryptedJSON(r, nil); err != nil {
			http.Error(w, "unauthorized", 401)
			return
		}
		p.writeEncryptedJSON(w, 200, map[string]any{"ok": true, "job": globalJob.Get()})
	}))
}

func inspectLocalFile(path string) (map[string]any, error) {
	st, err := os.Stat(path)
	if err != nil {
		return nil, err
	}
	if st.IsDir() {
		return nil, fmt.Errorf("path is a directory")
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	// Read first 256 KiB for magic, entropy, and hex preview; hash up to 64 MiB for fast remote triage
	hdr := make([]byte, 256*1024)
	hn, _ := io.ReadFull(f, hdr)
	hdr = hdr[:hn]

	magic := detectMagicBytes(hdr)
	ent := shannonEntropy(hdr)

	hMD5 := md5.New()
	hSHA256 := sha256.New()
	_, _ = hMD5.Write(hdr)
	_, _ = hSHA256.Write(hdr)
	hashedAll := true
	const maxHashBytes = 64 * 1024 * 1024
	if st.Size() > int64(hn) {
		rem := st.Size() - int64(hn)
		if rem > maxHashBytes {
			rem = maxHashBytes
			hashedAll = false
		}
		_, _ = io.CopyN(io.MultiWriter(hMD5, hSHA256), f, rem)
	}

	previewLen := 128
	if len(hdr) < previewLen {
		previewLen = len(hdr)
	}
	return map[string]any{
		"ok":           true,
		"path":         path,
		"name":         filepath.Base(path),
		"size":         st.Size(),
		"mtime":        st.ModTime().UTC().Format(time.RFC3339),
		"magic":        magic,
		"entropy":      math.Round(ent*1000) / 1000,
		"md5":          hexSum(hMD5),
		"sha256":       hexSum(hSHA256),
		"hash_partial": !hashedAll,
		"header_hex":   hex.EncodeToString(hdr[:previewLen]),
	}, nil
}

func detectMagicBytes(b []byte) string {
	if len(b) < 4 {
		return "Raw / Small Binary"
	}
	switch {
	case b[0] == 'M' && b[1] == 'Z':
		return "PE / Windows Executable (MZ)"
	case b[0] == 0x7f && b[1] == 'E' && b[2] == 'L' && b[3] == 'F':
		return "ELF Binary"
	case (b[0] == 0xcf && b[1] == 0xfa && b[2] == 0xed && b[3] == 0xfe) || (b[0] == 0xfe && b[1] == 0xed && b[2] == 0xfa && b[3] == 0xcf):
		return "Mach-O 64-bit Binary"
	case b[0] == 'M' && b[1] == 'D' && b[2] == 'M' && b[3] == 'P':
		return "Windows MiniDump (MDMP)"
	case b[0] == 'P' && b[1] == 'K' && b[2] == 0x03 && b[3] == 0x04:
		return "ZIP / APK / OOXML Archive"
	case b[0] == '%' && b[1] == 'P' && b[2] == 'D' && b[3] == 'F':
		return "PDF Document"
	case b[0] == 0x1f && b[1] == 0x8b:
		return "Gzip Compressed Stream"
	case b[0] == 'r' && b[1] == 'e' && b[2] == 'g' && b[3] == 'f':
		return "Windows Registry Hive (regf)"
	case len(b) >= 512 && b[510] == 0x55 && b[511] == 0xAA:
		if len(b) >= 1024 && string(b[512:520]) == "EFI PART" {
			return "GPT Disk Image"
		}
		return "MBR / FAT / NTFS Disk Image"
	default:
		return "Raw Binary / Memory Dump"
	}
}

func shannonEntropy(b []byte) float64 {
	if len(b) == 0 {
		return 0
	}
	var counts [256]int
	for _, c := range b {
		counts[c]++
	}
	n := float64(len(b))
	ent := 0.0
	for _, cnt := range counts {
		if cnt == 0 {
			continue
		}
		p := float64(cnt) / n
		ent -= p * math.Log2(p)
	}
	return ent
}

// ---------------------------------------------------------------------------
// Reverse-Connect (Outbound TLS + AES-256-GCM Beacon) for NAT/Firewall Endpoints
// ---------------------------------------------------------------------------
func executeLocalPeerTask(cmd string, rawPayload json.RawMessage) map[string]any {
	switch cmd {
	case "devices":
		return map[string]any{"ok": true, "disks": listDiskSources(), "memory": listMemorySources()}
	case "procs":
		return map[string]any{"ok": true, "processes": listLiveProcesses()}
	case "job":
		return map[string]any{"ok": true, "job": globalJob.Get()}
	case "fs/list":
		var req struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		dirPath := strings.TrimSpace(req.Path)
		if dirPath == "" {
			if cwd, err := os.Getwd(); err == nil {
				dirPath = cwd
			} else {
				dirPath = "/"
			}
		}
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			return map[string]any{"ok": false, "error": err.Error(), "path": dirPath}
		}
		out := make([]map[string]any, 0, len(entries))
		for _, e := range entries {
			info, _ := e.Info()
			var sz int64
			var mt string
			if info != nil {
				sz = info.Size()
				mt = info.ModTime().UTC().Format(time.RFC3339)
			}
			out = append(out, map[string]any{
				"name": e.Name(), "path": filepath.Join(dirPath, e.Name()),
				"is_dir": e.IsDir(), "size": sz, "mtime": mt,
			})
		}
		return map[string]any{"ok": true, "path": dirPath, "parent": filepath.Dir(dirPath), "entries": out}
	case "fs/inspect":
		var req struct {
			Path string `json:"path"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		res, err := inspectLocalFile(req.Path)
		if err != nil {
			return map[string]any{"ok": false, "error": err.Error()}
		}
		return res
	case "acquire":
		var req acquireReq
		_ = json.Unmarshal(rawPayload, &req)
		st, _, errMsg := startAcquireJob(req)
		if errMsg != "" {
			return map[string]any{"ok": false, "error": errMsg}
		}
		return map[string]any{"ok": true, "job": st}
	case "net/ifaces":
		return map[string]any{"ok": true, "interfaces": listNetworkInterfaces()}
	case "net/capture":
		var req struct {
			Iface       string `json:"iface"`
			DurationSec int    `json:"duration_sec"`
			MaxPackets  int    `json:"max_packets"`
		}
		_ = json.Unmarshal(rawPayload, &req)
		return runRemotePCAPCapture(req.Iface, req.DurationSec, req.MaxPackets)
	default:
		return map[string]any{"ok": false, "error": "unknown task cmd: " + cmd}
	}
}

// EnrolledCreds stores auto-provisioned agent credentials.
type EnrolledCreds struct {
	AgentID      string `json:"agent_id"`
	ServerURL    string `json:"server_url"`
	KeyHex       string `json:"key_hex"`
	ServerTLSFP  string `json:"server_tls_fp,omitempty"`
	PollInterval int    `json:"poll_interval"`
	EnrolledUTC  string `json:"enrolled_utc"`
}

const credsFileName = ".sandacquire_keys.json"

var (
	revMu      sync.RWMutex
	revRunning bool
	revCreds   EnrolledCreds
	revStopCh  chan struct{}
)

func loadEnrolledCreds() (EnrolledCreds, error) {
	var c EnrolledCreds
	b, err := os.ReadFile(credsFileName)
	if err != nil {
		return c, err
	}
	if err := json.Unmarshal(b, &c); err != nil {
		return c, err
	}
	if c.AgentID == "" || len(c.KeyHex) != 64 {
		return c, fmt.Errorf("incomplete credentials in %s", credsFileName)
	}
	return c, nil
}

func saveEnrolledCreds(c EnrolledCreds) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	// Write through a fresh 0600 temp file and rename it over the target: an attacker-placed
	// symlink at the destination is replaced, never followed, and a crash leaves no partial file.
	dir := filepath.Dir(credsFileName)
	tmp, err := os.CreateTemp(dir, ".sandacquire_keys-*.tmp")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Chmod(tmpName, 0o600); err != nil {
		os.Remove(tmpName)
		return err
	}
	if err := os.Rename(tmpName, credsFileName); err != nil {
		os.Remove(tmpName)
		return err
	}
	_ = os.Chmod(credsFileName, 0o600)
	return nil
}

// enrollWithServer performs automatic agent enrollment: sends short token,
// receives unique per-agent AES-256-GCM key, pins server TLS cert SHA-256 (TOFU), and persists locally.
func enrollWithServer(serverURL, enrollToken string) (EnrolledCreds, error) {
	base := strings.TrimRight(strings.TrimSpace(serverURL), "/")
	if base == "" {
		return EnrolledCreds{}, fmt.Errorf("server URL is required for enrollment")
	}
	base, err := requireSecureServerURL(base)
	if err != nil {
		return EnrolledCreds{}, err
	}
	// Re-enrolling against the same host keeps the pin that was confirmed before, so a certificate
	// swap cannot redirect an already-paired agent to another server.
	var mu sync.Mutex
	pinned := ""
	if prev, perr := loadEnrolledCreds(); perr == nil && sameHost(prev.ServerURL, base) {
		pinned = strings.ToLower(strings.TrimSpace(prev.ServerTLSFP))
	}
	var capturedFP string
	client := &http.Client{
		Timeout:   15 * time.Second,
		Transport: serverTransport(func() string { return pinned }, func(fp string) { mu.Lock(); capturedFP = fp; mu.Unlock() }),
	}

	host, _ := os.Hostname()
	cwd, _ := os.Getwd()
	reqBody, _ := json.Marshal(map[string]string{
		"token":    strings.TrimSpace(enrollToken),
		"hostname": host,
		"os":       runtime.GOOS,
		"arch":     runtime.GOARCH,
		"version":  appVersion,
		"cwd":      cwd,
	})
	resp, err := client.Post(base+"/api/peers/enroll", "application/json", bytes.NewReader(reqBody))
	if err != nil {
		return EnrolledCreds{}, fmt.Errorf("enrollment request failed: %w", err)
	}
	defer resp.Body.Close()
	var res struct {
		OK           bool   `json:"ok"`
		AgentID      string `json:"agent_id"`
		KeyHex       string `json:"key_hex"`
		PollInterval int    `json:"poll_interval"`
		Error        string `json:"error"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 65536)).Decode(&res); err != nil {
		return EnrolledCreds{}, fmt.Errorf("invalid enrollment response: %w", err)
	}
	if resp.StatusCode >= 400 || !res.OK || len(res.KeyHex) != 64 {
		if res.Error != "" {
			return EnrolledCreds{}, fmt.Errorf("enrollment rejected: %s", res.Error)
		}
		return EnrolledCreds{}, fmt.Errorf("enrollment rejected (HTTP %d)", resp.StatusCode)
	}
	if res.PollInterval < 1 {
		res.PollInterval = 3
	}
	mu.Lock()
	pin := capturedFP
	mu.Unlock()
	if pin != "" {
		fmt.Fprintf(os.Stderr, "[!] Server certificate is not signed by a trusted CA; pinning SHA-256=%s (first use). Verify it out-of-band.\n", pin)
	}
	creds := EnrolledCreds{
		AgentID:      res.AgentID,
		ServerURL:    base,
		KeyHex:       res.KeyHex,
		ServerTLSFP:  pin,
		PollInterval: res.PollInterval,
		EnrolledUTC:  time.Now().UTC().Format(time.RFC3339),
	}
	if err := saveEnrolledCreds(creds); err != nil {
		fmt.Fprintf(os.Stderr, "[!] Could not persist enrollment credentials: %v\n", err)
	}
	return creds, nil
}

func sameHost(a, b string) bool {
	ua, ea := url.Parse(strings.TrimRight(a, "/"))
	ub, eb := url.Parse(strings.TrimRight(b, "/"))
	return ea == nil && eb == nil && strings.EqualFold(ua.Host, ub.Host)
}

func runReverseConnect(serverURL, keyHex, enrollToken string, intervalSec int) error {
	var creds EnrolledCreds
	if strings.TrimSpace(enrollToken) != "" {
		c, err := enrollWithServer(serverURL, enrollToken)
		if err != nil {
			return err
		}
		creds = c
		fmt.Fprintf(os.Stderr, "[+] Auto-enrolled with %s (agent_id=%s, AES-256-GCM key & TLS pin saved to %s)\n", creds.ServerURL, creds.AgentID, credsFileName)
	} else if strings.TrimSpace(keyHex) == "" {
		c, err := loadEnrolledCreds()
		if err != nil {
			return fmt.Errorf("no -enroll-token or -connect-key provided, and could not load %s: %w", credsFileName, err)
		}
		creds = c
		if strings.TrimSpace(serverURL) != "" {
			creds.ServerURL = strings.TrimRight(strings.TrimSpace(serverURL), "/")
		}
	} else {
		host, _ := os.Hostname()
		creds = EnrolledCreds{
			AgentID:      fmt.Sprintf("%s-%s-%s", strings.ToLower(host), runtime.GOOS, runtime.GOARCH),
			ServerURL:    strings.TrimRight(strings.TrimSpace(serverURL), "/"),
			KeyHex:       strings.TrimSpace(keyHex),
			PollInterval: intervalSec,
		}
	}
	if intervalSec > 0 {
		creds.PollInterval = intervalSec
	}
	if creds.PollInterval < 1 {
		creds.PollInterval = 3
	}
	stopCh := make(chan struct{})
	revMu.Lock()
	revRunning = true
	revCreds = creds
	revStopCh = stopCh
	revMu.Unlock()
	return runReverseLoop(creds, stopCh)
}

func runReverseLoop(creds EnrolledCreds, stopCh chan struct{}) error {
	key, err := hex.DecodeString(strings.TrimSpace(creds.KeyHex))
	if err != nil || len(key) != 32 {
		return fmt.Errorf("invalid AES-256-GCM key length")
	}
	// Every connection is checked: CA-valid chain, or the pinned leaf, or (manual -connect-key
	// mode without a stored pin) the first leaf seen, which is then pinned for the whole session.
	var pinMu sync.Mutex
	pinnedFP := strings.ToLower(strings.TrimSpace(creds.ServerTLSFP))
	client := &http.Client{
		Timeout: 120 * time.Second,
		Transport: serverTransport(func() string {
			pinMu.Lock()
			defer pinMu.Unlock()
			return pinnedFP
		}, func(fp string) {
			pinMu.Lock()
			pinnedFP = fp
			pinMu.Unlock()
			fmt.Fprintf(os.Stderr, "[!] Server certificate is not signed by a trusted CA; pinning SHA-256=%s for this session (first use). Verify it out-of-band.\n", fp)
		}),
	}

	postEncrypted := func(path string, obj any) ([]byte, error) {
		plain, _ := json.Marshal(obj)
		enc, err := aesGCMEncrypt(key, plain)
		if err != nil {
			return nil, err
		}
		body, _ := json.Marshal(map[string]string{
			"agent_id": creds.AgentID,
			"enc":      base64.StdEncoding.EncodeToString(enc),
		})
		resp, err := client.Post(creds.ServerURL+path, "application/json", bytes.NewReader(body))
		if err != nil {
			return nil, err
		}
		defer resp.Body.Close()
		var env struct {
			Enc string `json:"enc"`
		}
		if err := json.NewDecoder(io.LimitReader(resp.Body, 4*1024*1024)).Decode(&env); err != nil {
			return nil, err
		}
		raw, err := base64.StdEncoding.DecodeString(env.Enc)
		if err != nil {
			return nil, err
		}
		return aesGCMDecrypt(key, raw)
	}

	host, _ := os.Hostname()
	fmt.Fprintf(os.Stderr, "[+] SandAcquire Reverse-Connect (TLS + AES-256-GCM) -> %s (agent=%s, interval=%ds)\n", creds.ServerURL, creds.AgentID, creds.PollInterval)
	for {
		select {
		case <-stopCh:
			return nil
		default:
		}
		cwd, _ := os.Getwd()
		rawResp, err := postEncrypted("/api/peers/reverse/poll", map[string]any{
			"agent_id": creds.AgentID, "hostname": host, "os": runtime.GOOS,
			"arch": runtime.GOARCH, "version": appVersion, "cwd": cwd, "active_job": globalJob.Get(),
		})
		if err == nil {
			var pollRes struct {
				Tasks []struct {
					ID      string          `json:"id"`
					Cmd     string          `json:"cmd"`
					Payload json.RawMessage `json:"payload"`
				} `json:"tasks"`
			}
			if json.Unmarshal(rawResp, &pollRes) == nil {
				for _, t := range pollRes.Tasks {
					var res map[string]any
					if t.Cmd == "fs/push" {
						res = pushFileToServer(t.Payload, creds.AgentID, postEncrypted)
					} else {
						res = executeLocalPeerTask(t.Cmd, t.Payload)
					}
					_, _ = postEncrypted("/api/peers/reverse/result", map[string]any{
						"agent_id": creds.AgentID, "task_id": t.ID, "result": res,
					})
				}
			}
		}
		select {
		case <-stopCh:
			return nil
		case <-time.After(time.Duration(creds.PollInterval) * time.Second):
		}
	}
}

func pushFileToServer(rawPayload json.RawMessage, agentID string, postEncrypted func(string, any) ([]byte, error)) map[string]any {
	var req struct {
		Path            string `json:"path"`
		MaxMB           int64  `json:"max_mb"`
		DeleteAfterPush bool   `json:"delete_after_push"`
	}
	_ = json.Unmarshal(rawPayload, &req)
	p := strings.TrimSpace(req.Path)
	if p == "" {
		return map[string]any{"ok": false, "error": "path is required"}
	}
	f, err := os.Open(p)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	fileClosed := false
	closeFile := func() {
		if !fileClosed {
			_ = f.Close()
			fileClosed = true
		}
	}
	defer closeFile()

	uid := fmt.Sprintf("up_%d", time.Now().UnixNano())
	fname := filepath.Base(p)
	var totalSize int64
	if st, serr := f.Stat(); serr == nil {
		totalSize = st.Size()
	}
	buf := make([]byte, 2*1024*1024) // 2 MiB encrypted chunks
	var sent int64
	maxBytes := req.MaxMB * 1024 * 1024
	if maxBytes > 0 && (totalSize == 0 || maxBytes < totalSize) {
		totalSize = maxBytes
	}
	var lastResp []byte

	for {
		toRead := len(buf)
		if maxBytes > 0 {
			rem := maxBytes - sent
			if rem <= 0 {
				break
			}
			if rem < int64(toRead) {
				toRead = int(rem)
			}
		}
		n, rerr := f.Read(buf[:toRead])
		eof := rerr == io.EOF || (maxBytes > 0 && sent+int64(n) >= maxBytes)
		if n > 0 || eof {
			respB, perr := postEncrypted("/api/peers/reverse/upload", map[string]any{
				"agent_id":   agentID,
				"upload_id":  uid,
				"filename":   fname,
				"total_size": totalSize,
				"eof":        eof,
				"data_b64":   base64.StdEncoding.EncodeToString(buf[:n]),
			})
			if perr != nil {
				return map[string]any{"ok": false, "error": fmt.Sprintf("chunk upload failed: %v", perr)}
			}
			sent += int64(n)
			lastResp = respB
		}
		if eof {
			break
		}
		if rerr != nil {
			return map[string]any{"ok": false, "error": rerr.Error()}
		}
	}

	var out map[string]any
	if err := json.Unmarshal(lastResp, &out); err != nil || out["ok"] != true {
		out = map[string]any{"ok": true, "filename": fname, "size": sent}
	}
	if req.DeleteAfterPush {
		closeFile()
		// Unlock 0400 read-only evidence files before removing local copy & sidecars
		removed := false
		for idx, target := range []string{p, p + ".manifest.json", p + ".sha256", p + ".audit.txt"} {
			if _, serr := os.Stat(target); serr == nil {
				_ = os.Chmod(target, 0600)
				if rerr := os.Remove(target); rerr == nil && idx == 0 {
					removed = true
				}
			}
		}
		out["deleted_local"] = removed
	}
	return out
}

func startReverseEnrollAsync(serverURL, enrollToken string) (EnrolledCreds, error) {
	creds, err := enrollWithServer(serverURL, enrollToken)
	if err != nil {
		return EnrolledCreds{}, err
	}
	revMu.Lock()
	if revStopCh != nil {
		close(revStopCh)
	}
	stopCh := make(chan struct{})
	revStopCh = stopCh
	revCreds = creds
	revRunning = true
	revMu.Unlock()
	go func() {
		_ = runReverseLoop(creds, stopCh)
		revMu.Lock()
		revRunning = false
		revMu.Unlock()
	}()
	return creds, nil
}

func getReverseStatus() map[string]any {
	revMu.RLock()
	defer revMu.RUnlock()
	return map[string]any{
		"running":       revRunning,
		"agent_id":      revCreds.AgentID,
		"server_url":    revCreds.ServerURL,
		"server_tls_fp": revCreds.ServerTLSFP,
		"enrolled_utc":  revCreds.EnrolledUTC,
	}
}
