//go:build darwin

package main

func capturePlatformPCAP(iface string, durationSec, maxPackets int) ([]byte, string, error) {
	data, err := captureViaTcpdump(iface, durationSec, maxPackets)
	if err != nil {
		return nil, "", err
	}
	return data, "tcpdump (darwin)", nil
}
