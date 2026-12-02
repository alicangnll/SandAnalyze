//go:build windows

package main

import (
	"bytes"
	"fmt"
	"net"
	"syscall"
	"time"
	"unsafe"
)

const (
	sioRcvAll  = 0x98000001
	soRcvTimeo = 0x1006
)

// capturePlatformPCAP uses Windows native raw IPv4 socket with SIO_RCVALL (promiscuous IPv4, zero Npcap needed, Admin required).
func capturePlatformPCAP(iface string, durationSec, maxPackets int) ([]byte, string, error) {
	bindIP := detectPreferredIP()
	ip := net.ParseIP(bindIP).To4()
	if ip == nil {
		ip = net.IPv4(127, 0, 0, 1)
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, syscall.IPPROTO_IP)
	if err != nil {
		return nil, "", fmt.Errorf("Windows raw socket failed (run as Administrator): %w", err)
	}
	defer syscall.Closesocket(fd)

	var sa syscall.SockaddrInet4
	copy(sa.Addr[:], ip)
	if err := syscall.Bind(fd, &sa); err != nil {
		return nil, "", fmt.Errorf("Windows raw socket bind(%s) failed: %w", bindIP, err)
	}

	inBuf := uint32(1)
	var bytesRet uint32
	if err := syscall.WSAIoctl(fd, sioRcvAll, (*byte)(unsafe.Pointer(&inBuf)), 4, nil, 0, &bytesRet, nil, 0); err != nil {
		return nil, "", fmt.Errorf("SIO_RCVALL failed (run as Administrator): %w", err)
	}

	// Set 500ms receive timeout so capture stops cleanly at durationSec
	_ = syscall.SetsockoptInt(fd, syscall.SOL_SOCKET, soRcvTimeo, 500)

	var out bytes.Buffer
	writePCAPHeader(&out, 101) // DLT_RAW (Raw IPv4)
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
		return nil, "", fmt.Errorf("no IPv4 packets captured within %ds on %s", durationSec, bindIP)
	}
	return out.Bytes(), "Win32 SIO_RCVALL raw IPv4 (pure Go)", nil
}
