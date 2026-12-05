package main

import (
	"fmt"
	"os"
	"runtime"
	"strings"
)

// requireDiskSource accepts only raw disk/volume devices. Acquisition runs as root/SU and copies
// whatever the caller names, so allowing a regular file here would turn an arbitrary privileged
// read into an arbitrary privileged write (source file -> attacker-chosen out_path).
func requireDiskSource(src string) error {
	if runtime.GOOS == "windows" {
		s := strings.ToLower(strings.TrimSpace(src))
		if strings.HasPrefix(s, `\\.\physicaldrive`) || strings.HasPrefix(s, `\\.\harddisk`) {
			return nil
		}
		if len(s) == 6 && strings.HasPrefix(s, `\\.\`) && s[4] >= 'a' && s[4] <= 'z' && s[5] == ':' {
			return nil // volume: \\.\C:
		}
		return fmt.Errorf("refusing to acquire %q as a disk: only \\.\\PhysicalDrive*, \\.\\Harddisk*Partition* or \\.\\<letter>: volume devices are allowed", src)
	}
	st, err := os.Stat(src)
	if err != nil {
		return fmt.Errorf("cannot stat %s: %w", src, err)
	}
	if st.Mode()&os.ModeDevice == 0 {
		return fmt.Errorf("refusing to acquire %s: disk acquisition accepts only block/character devices, not regular files or directories", src)
	}
	return nil
}

// requireMemorySource accepts kernel memory devices and procfs files, never regular files.
func requireMemorySource(src string) error {
	if runtime.GOOS == "windows" {
		s := strings.ToLower(strings.TrimSpace(src))
		if strings.HasPrefix(s, `\\.\`) {
			return nil
		}
		return fmt.Errorf("refusing to acquire %q as memory: only \\.\\ device objects are allowed", src)
	}
	if strings.HasPrefix(src, "/proc/") {
		return nil
	}
	return requireDiskSource(src)
}
