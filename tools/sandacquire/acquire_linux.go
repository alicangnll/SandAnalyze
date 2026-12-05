//go:build linux

package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

const blkGetSize64 = 0x80081272 // Linux BLKGETSIZE64 ioctl

func linuxBlockSize(f *os.File) int64 {
	var sz uint64
	_, _, errno := syscall.Syscall(syscall.SYS_IOCTL, f.Fd(), uintptr(blkGetSize64), uintptr(unsafe.Pointer(&sz)))
	if errno == 0 && sz > 0 {
		return int64(sz)
	}
	if st, err := f.Stat(); err == nil && st.Size() > 0 {
		return st.Size()
	}
	return 0
}

func isAndroidEnv() bool {
	if _, err := os.Stat("/system/build.prop"); err == nil {
		return true
	}
	if _, err := os.Stat("/dev/block/by-name"); err == nil {
		return true
	}
	return false
}

func listDiskSources() []DeviceInfo {
	var out []DeviceInfo
	seen := map[string]bool{}
	addMatch := func(pattern, kind, label string) {
		matches, _ := filepath.Glob(pattern)
		for _, p := range matches {
			if seen[p] {
				continue
			}
			seen[p] = true
			f, err := os.Open(p)
			if err != nil {
				out = append(out, DeviceInfo{Kind: kind, Path: p, Label: label + " (root required)", Readable: false})
				continue
			}
			sz := linuxBlockSize(f)
			_ = f.Close()
			out = append(out, DeviceInfo{Kind: kind, Path: p, SizeBytes: sz, Label: label, Readable: true})
		}
	}

	// Android block partitions (by-name symlinks first for clear forensic labels)
	addMatch("/dev/block/by-name/*", "partition", "Android Partition (by-name)")
	addMatch("/dev/block/bootdevice/by-name/*", "partition", "Android Bootdevice Partition")
	addMatch("/dev/block/mmcblk*", "disk", "Android eMMC / SD Block")
	addMatch("/dev/block/sda*", "disk", "Android UFS / SCSI Block")
	addMatch("/dev/block/dm-*", "partition", "Android Device-Mapper Volume")

	// Standard Linux block devices
	addMatch("/dev/sd*", "disk", "Linux SCSI/SATA Disk")
	addMatch("/dev/nvme*n*", "disk", "Linux NVMe Disk")
	addMatch("/dev/mmcblk*", "disk", "Linux MMC/SD Disk")
	addMatch("/dev/vd*", "disk", "Linux VirtIO Disk")
	return out
}

func listMemorySources() []DeviceInfo {
	var out []DeviceInfo
	candidates := []struct {
		path  string
		label string
	}{
		{"/dev/lime", "Physical RAM (LiME kernel module)"},
		{"/dev/fmem", "Physical RAM (fmem kernel module)"},
		{"/proc/kcore", "Kernel Virtual Memory ELF Core (/proc/kcore)"},
		{"/dev/mem", "Physical RAM (/dev/mem)"},
	}
	for _, c := range candidates {
		if _, err := os.Stat(c.path); err != nil {
			continue
		}
		f, oerr := os.Open(c.path)
		readable := oerr == nil
		sz := int64(0)
		if f != nil {
			if st, serr := f.Stat(); serr == nil {
				sz = st.Size()
			}
			_ = f.Close()
		}
		out = append(out, DeviceInfo{Kind: "memory", Path: c.path, SizeBytes: sz, Label: c.label, Readable: readable})
	}
	envTag := "Linux"
	if isAndroidEnv() {
		envTag = "Android"
	}
	out = append(out, DeviceInfo{
		Kind:     "process",
		Path:     "pid:<PID>",
		Label:    fmt.Sprintf("%s Process Memory Dump (/proc/<pid>/maps + /proc/<pid>/mem)", envTag),
		Readable: true,
	})
	return out
}

func acquireDisk(opts AcquireOptions) (*AcquireManifest, error) {
	src := opts.Source
	if src == "" || src == "auto" {
		// Prefer Android userdata if present, else /dev/block/mmcblk0, else /dev/sda
		for _, cand := range []string{
			"/dev/block/by-name/userdata",
			"/dev/block/bootdevice/by-name/userdata",
			"/dev/block/mmcblk0",
			"/dev/block/sda",
			"/dev/sda",
			"/dev/nvme0n1",
		} {
			if _, err := os.Stat(cand); err == nil {
				src = cand
				break
			}
		}
	}
	if err := requireDiskSource(src); err != nil {
		return nil, err
	}
	f, err := os.Open(src)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s (run as root / su): %w", src, err)
	}
	defer f.Close()
	sz := linuxBlockSize(f)
	note := "Linux raw block device acquisition"
	if isAndroidEnv() {
		note = "Android raw block/partition acquisition"
	}
	return streamCopyWithHashes(f, src, opts, sz, note)
}

type vmaEntry struct {
	Start  uint64 `json:"start"`
	End    uint64 `json:"end"`
	Size   uint64 `json:"size"`
	Perms  string `json:"perms"`
	Path   string `json:"path"`
	Dumped bool   `json:"dumped"`
}

func acquireMemory(opts AcquireOptions) (*AcquireManifest, error) {
	src := strings.TrimSpace(opts.Source)
	if strings.HasPrefix(strings.ToLower(src), "pid:") {
		pid, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(src), "pid:"))
		if err != nil || pid <= 0 {
			return nil, fmt.Errorf("invalid pid specification: %s", src)
		}
		return acquireProcMem(pid, opts)
	}

	candidates := []string{src}
	if src == "" || src == "auto" {
		candidates = []string{"/dev/lime", "/dev/fmem", "/proc/kcore", "/dev/mem"}
	}
	var lastErr error
	for _, c := range candidates {
		if err := requireMemorySource(c); err != nil {
			lastErr = err
			continue
		}
		f, err := os.Open(c)
		if err == nil {
			defer f.Close()
			return streamCopyWithHashes(f, c, opts, 0, "Android/Linux kernel memory acquisition")
		}
		lastErr = err
	}
	return nil, fmt.Errorf("no readable kernel memory source found (%v). Run as root (su) or use -source pid:<PID> to dump an Android/Linux process via /proc/<pid>/mem", lastErr)
}

func acquireProcMem(pid int, opts AcquireOptions) (*AcquireManifest, error) {
	mapsPath := fmt.Sprintf("/proc/%d/maps", pid)
	memPath := fmt.Sprintf("/proc/%d/mem", pid)

	mf, err := os.Open(mapsPath)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s: %w", mapsPath, err)
	}
	defer mf.Close()

	memFile, err := os.Open(memPath)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s (root / same-uid required): %w", memPath, err)
	}
	defer memFile.Close()

	var vmas []vmaEntry
	sc := bufio.NewScanner(mf)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		perms := fields[1]
		if !strings.HasPrefix(perms, "r") {
			continue
		}
		parts := strings.SplitN(fields[0], "-", 2)
		if len(parts) != 2 {
			continue
		}
		start, e1 := strconv.ParseUint(parts[0], 16, 64)
		end, e2 := strconv.ParseUint(parts[1], 16, 64)
		if e1 != nil || e2 != nil || end <= start {
			continue
		}
		path := ""
		if len(fields) >= 6 {
			path = strings.Join(fields[5:], " ")
		}
		// Skip special kernel vvar/vsyscall pages that fail pread
		if path == "[vvar]" || path == "[vsyscall]" {
			continue
		}
		vmas = append(vmas, vmaEntry{Start: start, End: end, Size: end - start, Perms: perms, Path: path})
	}

	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		buf := make([]byte, 64*1024)
		for i := range vmas {
			v := &vmas[i]
			off := v.Start
			for off < v.End {
				toRead := uint64(len(buf))
				if v.End-off < toRead {
					toRead = v.End - off
				}
				n, rerr := memFile.ReadAt(buf[:toRead], int64(off))
				if n > 0 {
					v.Dumped = true
					if _, werr := pw.Write(buf[:n]); werr != nil {
						return
					}
					off += uint64(n)
				}
				if rerr != nil {
					break
				}
			}
		}
	}()

	manifest, err := streamCopyWithHashes(pr, fmt.Sprintf("pid:%d (/proc/%d/mem)", pid, pid), opts, 0, "Android/Linux process VMA memory dump via /proc/<pid>/maps + /proc/<pid>/mem")
	if err != nil {
		return nil, err
	}
	// Save VMA map alongside image for SandAnalyze address reconstruction
	if vmaBytes, jerr := json.MarshalIndent(vmas, "", "  "); jerr == nil {
		_ = os.WriteFile(opts.OutPath+".vmas.json", vmaBytes, 0o600)
	}
	return manifest, nil
}
