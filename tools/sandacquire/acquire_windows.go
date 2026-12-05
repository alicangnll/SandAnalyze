//go:build windows

package main

import (
	"crypto/md5"
	"crypto/sha1"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"
	"unsafe"
)

const (
	ioctlDiskGetLengthInfo = 0x0007405C
	processQueryInfo       = 0x0400
	processVMRead          = 0x0010
	miniDumpWithFullMemory = 0x00000002
	miniDumpWithHandleData = 0x00000004
	miniDumpWithUnloaded   = 0x00000020
	miniDumpWithFullInfo   = 0x00000800
	miniDumpWithThreadInfo = 0x00001000
	memCommit              = 0x1000
	pageNoAccess           = 0x01
	pageGuard              = 0x100
)

var (
	modKernel32           = syscall.NewLazyDLL("kernel32.dll")
	procOpenProcess       = modKernel32.NewProc("OpenProcess")
	procReadProcessMemory = modKernel32.NewProc("ReadProcessMemory")
	procVirtualQueryEx    = modKernel32.NewProc("VirtualQueryEx")
	modDbghelp            = syscall.NewLazyDLL("dbghelp.dll")
	procMiniDumpWriteDump = modDbghelp.NewProc("MiniDumpWriteDump")
)

type memoryBasicInfo struct {
	BaseAddress       uintptr
	AllocationBase    uintptr
	AllocationProtect uint32
	_                 uint32
	RegionSize        uintptr
	State             uint32
	Protect           uint32
	Type              uint32
	_                 uint32
}

func openRawHandle(path string) (syscall.Handle, error) {
	p, err := syscall.UTF16PtrFromString(path)
	if err != nil {
		return syscall.InvalidHandle, err
	}
	return syscall.CreateFile(
		p,
		syscall.GENERIC_READ,
		syscall.FILE_SHARE_READ|syscall.FILE_SHARE_WRITE,
		nil,
		syscall.OPEN_EXISTING,
		syscall.FILE_ATTRIBUTE_NORMAL,
		0,
	)
}

func getDiskLength(h syscall.Handle) int64 {
	var buf [8]byte
	var ret uint32
	err := syscall.DeviceIoControl(h, ioctlDiskGetLengthInfo, nil, 0, &buf[0], uint32(len(buf)), &ret, nil)
	if err != nil || ret < 8 {
		return 0
	}
	return int64(binary.LittleEndian.Uint64(buf[:]))
}

func listDiskSources() []DeviceInfo {
	var out []DeviceInfo
	for i := 0; i < 16; i++ {
		p := fmt.Sprintf(`\\.\PhysicalDrive%d`, i)
		h, err := openRawHandle(p)
		if err != nil {
			// Distinguish Access Denied (disk exists) vs File Not Found
			if err == syscall.ERROR_ACCESS_DENIED {
				out = append(out, DeviceInfo{
					Kind: "disk", Path: p, Label: "Physical Disk (Run as Administrator)", Readable: false,
				})
			}
			continue
		}
		sz := getDiskLength(h)
		_ = syscall.CloseHandle(h)
		out = append(out, DeviceInfo{
			Kind: "disk", Path: p, SizeBytes: sz, Label: "Windows Physical Drive", Readable: true,
		})
	}
	for ch := 'C'; ch <= 'Z'; ch++ {
		p := fmt.Sprintf(`\\.\%c:`, ch)
		h, err := openRawHandle(p)
		if err != nil {
			continue
		}
		sz := getDiskLength(h)
		_ = syscall.CloseHandle(h)
		out = append(out, DeviceInfo{
			Kind: "partition", Path: p, SizeBytes: sz, Label: fmt.Sprintf("Logical Volume %c:", ch), Readable: true,
		})
	}
	return out
}

func listMemorySources() []DeviceInfo {
	var out []DeviceInfo
	for _, dev := range []string{`\\.\pmem`, `\\.\WinPmem`} {
		h, err := openRawHandle(dev)
		if err == nil {
			_ = syscall.CloseHandle(h)
			out = append(out, DeviceInfo{Kind: "memory", Path: dev, Label: "Physical RAM (WinPmem driver)", Readable: true})
		} else if err == syscall.ERROR_ACCESS_DENIED {
			out = append(out, DeviceInfo{Kind: "memory", Path: dev, Label: "Physical RAM (Admin required)", Readable: false})
		}
	}
	out = append(out, DeviceInfo{
		Kind:     "process",
		Path:     "pid:<PID>",
		Label:    "Live Process Full Memory Dump (MiniDump .dmp or VirtualQueryEx .raw)",
		Readable: true,
	})
	return out
}

func acquireDisk(opts AcquireOptions) (*AcquireManifest, error) {
	src := opts.Source
	if src == "" || src == "auto" {
		src = `\\.\PhysicalDrive0`
	}
	if err := requireDiskSource(src); err != nil {
		return nil, err
	}
	h, err := openRawHandle(src)
	if err != nil {
		return nil, fmt.Errorf("cannot open %s (run as Administrator): %w", src, err)
	}
	sz := getDiskLength(h)
	f := os.NewFile(uintptr(h), src)
	defer f.Close()
	return streamCopyWithHashes(f, src, opts, sz, "Windows raw disk acquisition via CreateFileW")
}

func acquireMemory(opts AcquireOptions) (*AcquireManifest, error) {
	src := strings.TrimSpace(opts.Source)
	if strings.HasPrefix(strings.ToLower(src), "pid:") {
		pid, err := strconv.Atoi(strings.TrimPrefix(strings.ToLower(src), "pid:"))
		if err != nil || pid <= 0 {
			return nil, fmt.Errorf("invalid pid specification: %s", src)
		}
		if strings.HasSuffix(strings.ToLower(opts.OutPath), ".dmp") && !opts.Compress {
			return acquireWindowsMiniDump(uint32(pid), opts)
		}
		return acquireWindowsProcessRaw(uint32(pid), opts)
	}

	// Physical RAM via WinPmem device or explicit path
	candidates := []string{src}
	if src == "" || src == "auto" {
		candidates = []string{`\\.\pmem`, `\\.\WinPmem`}
	}
	for _, c := range candidates {
		if err := requireMemorySource(c); err != nil {
			continue
		}
		h, err := openRawHandle(c)
		if err == nil {
			f := os.NewFile(uintptr(h), c)
			defer f.Close()
			return streamCopyWithHashes(f, c, opts, 0, "Windows physical RAM acquisition via WinPmem device")
		}
	}
	return nil, fmt.Errorf("no physical RAM device (\\\\.\\pmem / \\\\.\\WinPmem) loaded. Load a signed WinPmem driver for full physical RAM, or dump any process natively via -source pid:<PID>")
}

func acquireWindowsMiniDump(pid uint32, opts AcquireOptions) (*AcquireManifest, error) {
	hProc, _, err := procOpenProcess.Call(uintptr(processQueryInfo|processVMRead), 0, uintptr(pid))
	if hProc == 0 {
		return nil, fmt.Errorf("OpenProcess(PID %d) failed: %w", pid, err)
	}
	defer syscall.CloseHandle(syscall.Handle(hProc))

	if err := os.MkdirAll(filepath.Dir(opts.OutPath), 0o755); err != nil && filepath.Dir(opts.OutPath) != "." {
		return nil, err
	}
	outFile, err := os.OpenFile(opts.OutPath, os.O_CREATE|os.O_RDWR|os.O_TRUNC, 0o600)
	if err != nil {
		return nil, err
	}
	defer outFile.Close()

	start := time.Now().UTC()
	dumpFlags := uintptr(miniDumpWithFullMemory | miniDumpWithHandleData | miniDumpWithUnloaded | miniDumpWithFullInfo | miniDumpWithThreadInfo)
	r1, _, callErr := procMiniDumpWriteDump.Call(hProc, uintptr(pid), outFile.Fd(), dumpFlags, 0, 0, 0)
	if r1 == 0 {
		return nil, fmt.Errorf("MiniDumpWriteDump(PID %d) failed: %w", pid, callErr)
	}
	_ = outFile.Sync()

	// Hash the resulting minidump for chain-of-custody
	if _, err := outFile.Seek(0, io.SeekStart); err != nil {
		return nil, err
	}
	hMD5, hSHA1, hSHA256 := md5.New(), sha1.New(), sha256.New()
	n, err := io.Copy(io.MultiWriter(hMD5, hSHA1, hSHA256), outFile)
	if err != nil {
		return nil, err
	}
	end := time.Now().UTC()
	host, _ := os.Hostname()
	return &AcquireManifest{
		Tool: "SandAcquire", Version: appVersion, Mode: "mem",
		OS: "windows", Arch: os.Getenv("PROCESSOR_ARCHITECTURE"), Hostname: host,
		Source: fmt.Sprintf("pid:%d (MiniDumpWriteDump)", pid), OutputFile: opts.OutPath,
		StartedUTC: start.Format(time.RFC3339), FinishedUTC: end.Format(time.RFC3339),
		DurationSec: end.Sub(start).Seconds(), BytesWritten: n, BlockSize: opts.BlockSize,
		RawMD5: hexSum(hMD5), RawSHA1: hexSum(hSHA1), RawSHA256: hexSum(hSHA256),
		Notes: "Windows full-memory MiniDump (.dmp) via dbghelp.dll!MiniDumpWriteDump",
	}, nil
}

func acquireWindowsProcessRaw(pid uint32, opts AcquireOptions) (*AcquireManifest, error) {
	hProc, _, err := procOpenProcess.Call(uintptr(processQueryInfo|processVMRead), 0, uintptr(pid))
	if hProc == 0 {
		return nil, fmt.Errorf("OpenProcess(PID %d) failed: %w", pid, err)
	}
	defer syscall.CloseHandle(syscall.Handle(hProc))

	pr, pw := io.Pipe()
	go func() {
		defer pw.Close()
		var addr uintptr
		var mbi memoryBasicInfo
		mbiSize := unsafe.Sizeof(mbi)
		buf := make([]byte, 64*1024)
		for {
			r, _, _ := procVirtualQueryEx.Call(hProc, addr, uintptr(unsafe.Pointer(&mbi)), mbiSize)
			if r == 0 {
				break
			}
			if mbi.State == memCommit && (mbi.Protect&pageNoAccess) == 0 && (mbi.Protect&pageGuard) == 0 {
				rem := mbi.RegionSize
				cur := mbi.BaseAddress
				for rem > 0 {
					chunk := uintptr(len(buf))
					if rem < chunk {
						chunk = rem
					}
					var readBytes uintptr
					ok, _, _ := procReadProcessMemory.Call(hProc, cur, uintptr(unsafe.Pointer(&buf[0])), chunk, uintptr(unsafe.Pointer(&readBytes)))
					if ok != 0 && readBytes > 0 {
						if _, werr := pw.Write(buf[:readBytes]); werr != nil {
							return
						}
					}
					cur += chunk
					rem -= chunk
				}
			}
			next := mbi.BaseAddress + mbi.RegionSize
			if next <= addr {
				break
			}
			addr = next
		}
	}()

	return streamCopyWithHashes(pr, fmt.Sprintf("pid:%d (ReadProcessMemory)", pid), opts, 0, "Windows committed process virtual memory raw dump via VirtualQueryEx + ReadProcessMemory")
}
