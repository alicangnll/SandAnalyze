//go:build linux

package main

import (
	"bytes"
	"fmt"
	"syscall"
	"time"
)

// capturePlatformPCAP tries tcpdump first, then falls back to a pure-Go AF_PACKET raw socket sniffer (zero dependencies).
func capturePlatformPCAP(iface string, durationSec, maxPackets int) ([]byte, string, error) {
	if data, err := captureViaTcpdump(iface, durationSec, maxPackets); err == nil {
		return data, "tcpdump (linux/android)", nil
	}

	// Pure-Go AF_PACKET SOCK_RAW (ETH_P_ALL = 0x0003 in network byte order = 0x0300 on LE)
	proto := int((0x0003 << 8) & 0xFFFF)
	fd, err := syscall.Socket(syscall.AF_PACKET, syscall.SOCK_RAW, proto)
	if err != nil {
		return nil, "", fmt.Errorf("AF_PACKET raw capture failed (root / CAP_NET_RAW required): %w", err)
	}
	defer syscall.Close(fd)

	tv := syscall.Timeval{Sec: 1, Usec: 0}
	_ = syscall.SetsockoptTimeval(fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)

	var out bytes.Buffer
	writePCAPHeader(&out, 1) // DLT_EN10MB (Ethernet)
	pktBuf := make([]byte, 65535)
	deadline := time.Now().Add(time.Duration(durationSec) * time.Second)
	count := 0

	for time.Now().Before(deadline) && (maxPackets == 0 || count < maxPackets) && out.Len() < maxRemotePCAPBytes {
		n, _, rerr := syscall.Recvfrom(fd, pktBuf, 0)
		if rerr != nil {
			continue
		}
		if n > 0 {
			writePCAPPacket(&out, time.Now().UTC(), pktBuf[:n])
			count++
		}
	}
	if count == 0 {
		return nil, "", fmt.Errorf("no packets captured within %ds", durationSec)
	}
	return out.Bytes(), "AF_PACKET raw socket (pure Go)", nil
}
