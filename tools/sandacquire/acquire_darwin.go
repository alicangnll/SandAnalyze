//go:build darwin

package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const (
	// Darwin <sys/disk.h> ioctl request codes
	dkiocGetBlockSize  = 0x40046418 // _IOR('d', 24, uint32_t)
	dkiocGetBlockCount = 0x40086419 // _IOR('d', 25, uint64_t)
)

func darwinDiskSize(f *os.File) int64 {
	var blkSize uint32
	var blkCount uint64
	_, _, e1 := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(dkiocGetBlockSize), uintptr(unsafe.Pointer(&blkSize)))
	_, _, e2 := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(dkiocGetBlockCount), uintptr(unsafe.Pointer(&blkCount)))
	if e1 == 0 && e2 == 0 && blkSize > 0 && blkCount > 0 {
		return int64(uint64(blkSize) * blkCount)
	}
	if st, err := f.Stat(); err == nil && st.Size() > 0 {
		return st.Size()
	}
	return 0
}

func listDiskSources() []DeviceInfo {
	var out []DeviceInfo
	matches, _ := filepath.Glob("/dev/rdisk*")
	for _, p := range matches {
		base := filepath.Base(p)
		kind := "disk"
		label := "macOS Raw Disk (unbuffered)"
		if strings.Contains(base[5:], "s") {
			kind = "partition"
			label = "macOS Raw Partition / APFS Container"
		}
		f, err := os.Open(p)
		if err != nil {
			out = append(out, DeviceInfo{
				Kind: kind, Path: p, Label: label + " (sudo required)", Readable: false,
			})
			continue
		}
		sz := darwinDiskSize(f)
		_ = f.Close()
		out = append(out, DeviceInfo{
			Kind: kind, Path: p, SizeBytes: sz, Label: label, Readable: true,
		})
	}
	return out
}

func listMemorySources() []DeviceInfo {
	var out []DeviceInfo
	if _, err := os.Stat("/dev/pmem"); err == nil {
		f, oerr := os.Open("/dev/pmem")
		readable := oerr == nil
		if f != nil {
			_ = f.Close()
		}
		out = append(out, DeviceInfo{Kind: "memory", Path: "/dev/pmem", Label: "macOS Physical RAM (OSXPMem)", Readable: readable})
	}
	out = append(out, DeviceInfo{
		Kind:     "process",
		Path:     "pid:<PID>",
		Label:    "macOS Process Memory Core Dump (via lldb / gcore)",
		Readable: true,
	})
	return out
}

func acquireDisk(opts AcquireOptions) (*AcquireManifest, error) {
	src := opts.Source
	if src == "" || src == "auto" {
		src = "/dev/rdisk0"
	}
	if err := requireDiskSource(src); err != nil {
		return nil, err
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s (run with sudo / grant Full Disk Access): %w", src, err)
	}
	defer f.Close()
	sz := darwinDiskSize(f)
	return streamCopyWithHashes(f, src, opts, sz, "macOS raw disk acquisition via /dev/rdisk*")
}

func acquireMemory(opts AcquireOptions) (*AcquireManifest, error) {
	src := strings.TrimSpace(opts.Source)
	if strings.HasPrefix(strings.ToLower(src), "pid:") {
		pid, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(src), "pid:"))
		if err != nil || pid <= 0 {
			return nil, fmt.Errorf("invalid pid specification: %s", src)
		}
		return acquireDarwinProcessMemory(pid, opts)
	}

	if src == "" || src == "auto" {
		src = "/dev/pmem"
	}
	if err := requireMemorySource(src); err != nil {
		return nil, err
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, fmt.Errorf("cannot open physical RAM device %s (macOS SIP restricts physical RAM without OSXPMem; use -source pid:<PID> for live process memory): %w", src, err)
	}
	defer f.Close()
	return streamCopyWithHashes(f, src, opts, 0, "macOS physical RAM acquisition")
}

func acquireDarwinProcessMemory(pid int, opts AcquireOptions) (*AcquireManifest, error) {
	// The core is written to a private directory whose name contains only safe characters: the
	// caller-supplied output path never reaches the LLDB command line (a newline in it would start
	// a new debugger command running as root).
	coreDir, err := os.MkdirTemp("", "sandacquire-core-")
	if err != nil {
		return nil, fmt.Errorf("cannot create a private directory for the core dump: %w", err)
	}
	defer os.RemoveAll(coreDir)
	tmpCore := filepath.Join(coreDir, "core")

	// Try lldb process save-core (ships with macOS Command Line Tools), fallback to gcore
	var cmd *exec.Cmd
	if lldbPath, err := exec.LookPath("lldb"); err == nil {
		cmd = exec.Command(lldbPath, "--batch", "-o", fmt.Sprintf("process attach --pid %d", pid), "-o", fmt.Sprintf("process save-core %s", tmpCore), "-o", "detach", "-o", "quit")
	} else if gcorePath, err := exec.LookPath("gcore"); err == nil {
		cmd = exec.Command(gcorePath, "-o", tmpCore, strconv.Itoa(pid))
	} else {
		return nil, fmt.Errorf("neither lldb nor gcore found on PATH for macOS process core capture")
	}

	if out, err := cmd.CombinedOutput(); err != nil {
		return nil, fmt.Errorf("process memory capture failed for PID %d (ensure sudo & SIP/task_for_pid permission): %v — %s", pid, err, strings.TrimSpace(string(out)))
	}
	f, err := os.Open(tmpCore)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	st, _ := f.Stat()
	sz := int64(0)
	if st != nil {
		sz = st.Size()
	}
	return streamCopyWithHashes(f, fmt.Sprintf("pid:%d (Mach-O core)", pid), opts, sz, "macOS process Mach-O core memory dump")
}
