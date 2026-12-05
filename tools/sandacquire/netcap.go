package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"net"
	"os"
	"os/exec"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const maxRemotePCAPBytes = 32 * 1024 * 1024 // 32 MiB cap for encrypted RPC upload

// listNetworkInterfaces returns active interfaces and their IPv4/IPv6 addresses.
func listNetworkInterfaces() []map[string]any {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil
	}
	out := make([]map[string]any, 0, len(ifaces))
	for _, ifc := range ifaces {
		var addrs []string
		if al, err := ifc.Addrs(); err == nil {
			for _, a := range al {
				addrs = append(addrs, a.String())
			}
		}
		out = append(out, map[string]any{
			"name":  ifc.Name,
			"mac":   ifc.HardwareAddr.String(),
			"flags": ifc.Flags.String(),
			"up":    (ifc.Flags & net.FlagUp) != 0,
			"addrs": addrs,
		})
	}
	return out
}

// writePCAPHeader writes a standard 24-byte classic libpcap (LE, microsecond) global header.
func writePCAPHeader(buf *bytes.Buffer, linkType uint32) {
	_ = binary.Write(buf, binary.LittleEndian, uint32(0xa1b2c3d4))
	_ = binary.Write(buf, binary.LittleEndian, uint16(2))
	_ = binary.Write(buf, binary.LittleEndian, uint16(4))
	_ = binary.Write(buf, binary.LittleEndian, int32(0))
	_ = binary.Write(buf, binary.LittleEndian, uint32(0))
	_ = binary.Write(buf, binary.LittleEndian, uint32(65535))
	_ = binary.Write(buf, binary.LittleEndian, linkType)
}

// writePCAPPacket appends a single packet record to a classic libpcap buffer.
func writePCAPPacket(buf *bytes.Buffer, ts time.Time, pkt []byte) {
	_ = binary.Write(buf, binary.LittleEndian, uint32(ts.Unix()))
	_ = binary.Write(buf, binary.LittleEndian, uint32(ts.Nanosecond()/1000))
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(pkt)))
	_ = binary.Write(buf, binary.LittleEndian, uint32(len(pkt)))
	buf.Write(pkt)
}

// captureViaTcpdump runs system tcpdump (available natively on macOS and most Linux/rooted Android)
// into a temporary libpcap file with a strict context timeout.
func captureViaTcpdump(iface string, durationSec, maxPackets int) ([]byte, error) {
	// The agent runs as root: resolve tcpdump from fixed system locations first so a writable
	// PATH entry cannot substitute another program.
	bin := ""
	for _, cand := range []string{"/usr/sbin/tcpdump", "/sbin/tcpdump", "/usr/bin/tcpdump", "/system/xbin/tcpdump", "/system/bin/tcpdump"} {
		if st, err := os.Stat(cand); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			bin = cand
			break
		}
	}
	if bin == "" {
		var err error
		if bin, err = exec.LookPath("tcpdump"); err != nil {
			return nil, err
		}
	}
	// Private temporary file (0600, unpredictable name): the capture may contain sensitive traffic.
	tf, err := os.CreateTemp("", "sa_cap_*.pcap")
	if err != nil {
		return nil, err
	}
	tmp := tf.Name()
	tf.Close()
	defer os.Remove(tmp)

	args := []string{"-U", "-s", "0", "-w", tmp}
	if iface != "" && iface != "auto" {
		if runtime.GOOS == "darwin" && iface == "any" {
			iface = "en0"
		}
		args = append(args, "-i", iface)
	}
	if maxPackets > 0 {
		args = append(args, "-c", strconv.Itoa(maxPackets))
	}

	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(durationSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, bin, args...)
	out, runErr := cmd.CombinedOutput()

	data, rerr := os.ReadFile(tmp)
	if rerr != nil || len(data) < 24 {
		if runErr != nil {
			return nil, fmt.Errorf("tcpdump failed (run with sudo/root): %s", strings.TrimSpace(string(out)))
		}
		return nil, fmt.Errorf("tcpdump produced no packets")
	}
	if len(data) > maxRemotePCAPBytes {
		data = data[:maxRemotePCAPBytes]
	}
	return data, nil
}

// runRemotePCAPCapture captures live traffic for durationSec/maxPackets and returns an RPC-ready map.
func runRemotePCAPCapture(iface string, durationSec, maxPackets int) map[string]any {
	if durationSec < 1 {
		durationSec = 10
	}
	if durationSec > 120 {
		durationSec = 120
	}
	if maxPackets < 0 {
		maxPackets = 0
	}
	if maxPackets > 500000 {
		maxPackets = 500000
	}
	iface = strings.TrimSpace(iface)
	if iface == "" {
		if runtime.GOOS == "darwin" {
			iface = "en0"
		} else {
			iface = "any"
		}
	}

	data, method, err := capturePlatformPCAP(iface, durationSec, maxPackets)
	if err != nil {
		return map[string]any{"ok": false, "error": err.Error()}
	}
	sum := sha256.Sum256(data)
	host, _ := os.Hostname()
	safeHost := strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' {
			return r
		}
		return '-'
	}, host)
	fname := fmt.Sprintf("capture_%s_%s.pcap", strings.Trim(safeHost, "-"), time.Now().UTC().Format("20060102_150405Z"))
	return map[string]any{
		"ok":       true,
		"filename": fname,
		"iface":    iface,
		"method":   method,
		"size":     len(data),
		"sha256":   hex.EncodeToString(sum[:]),
		"pcap_b64": base64.StdEncoding.EncodeToString(data),
	}
}
