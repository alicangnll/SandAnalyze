package main

import (
	"encoding/csv"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
)

type procItem struct {
	PID   int    `json:"pid"`
	PPID  int    `json:"ppid"`
	User  string `json:"user"`
	RSSKB int64  `json:"rss_kb"`
	Name  string `json:"name"`
	Cmd   string `json:"cmd"`
}

func listLiveProcesses() []procItem {
	switch runtime.GOOS {
	case "linux":
		return listProcsLinux()
	case "windows":
		return listProcsWindows()
	default:
		return listProcsDarwin()
	}
}

func listProcsDarwin() []procItem {
	out, err := exec.Command("ps", "-axo", "pid=,ppid=,user=,rss=,comm=").Output()
	if err != nil {
		return nil
	}
	var res []procItem
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		pid, err := strconv.Atoi(fields[0])
		if err != nil || pid <= 0 {
			continue
		}
		ppid, _ := strconv.Atoi(fields[1])
		rss, _ := strconv.ParseInt(fields[3], 10, 64)
		cmd := strings.Join(fields[4:], " ")
		res = append(res, procItem{
			PID: pid, PPID: ppid, User: fields[2], RSSKB: rss,
			Name: filepath.Base(cmd), Cmd: cmd,
		})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].RSSKB > res[j].RSSKB })
	if len(res) > 250 {
		res = res[:250]
	}
	return res
}

func listProcsLinux() []procItem {
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var res []procItem
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		pid, err := strconv.Atoi(e.Name())
		if err != nil || pid <= 0 {
			continue
		}
		commB, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		cmdB, _ := os.ReadFile(filepath.Join("/proc", e.Name(), "cmdline"))
		name := strings.TrimSpace(string(commB))
		cmd := strings.TrimSpace(strings.ReplaceAll(string(cmdB), "\x00", " "))
		if cmd == "" {
			cmd = name
		}
		var ppid int
		var rss int64
		if stB, serr := os.ReadFile(filepath.Join("/proc", e.Name(), "status")); serr == nil {
			for _, ln := range strings.Split(string(stB), "\n") {
				if strings.HasPrefix(ln, "PPid:") {
					ppid, _ = strconv.Atoi(strings.TrimSpace(strings.TrimPrefix(ln, "PPid:")))
				} else if strings.HasPrefix(ln, "VmRSS:") {
					f := strings.Fields(strings.TrimPrefix(ln, "VmRSS:"))
					if len(f) > 0 {
						rss, _ = strconv.ParseInt(f[0], 10, 64)
					}
				}
			}
		}
		res = append(res, procItem{PID: pid, PPID: ppid, RSSKB: rss, Name: name, Cmd: cmd})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].RSSKB > res[j].RSSKB })
	if len(res) > 250 {
		res = res[:250]
	}
	return res
}

func listProcsWindows() []procItem {
	out, err := exec.Command("tasklist", "/FO", "CSV", "/NH").Output()
	if err != nil {
		return nil
	}
	r := csv.NewReader(strings.NewReader(string(out)))
	rows, _ := r.ReadAll()
	var res []procItem
	for _, row := range rows {
		if len(row) < 5 {
			continue
		}
		pid, err := strconv.Atoi(strings.TrimSpace(row[1]))
		if err != nil || pid <= 0 {
			continue
		}
		memStr := strings.Map(func(c rune) rune {
			if c >= '0' && c <= '9' {
				return c
			}
			return -1
		}, row[4])
		rss, _ := strconv.ParseInt(memStr, 10, 64)
		res = append(res, procItem{PID: pid, RSSKB: rss, Name: row[0], Cmd: row[0]})
	}
	sort.Slice(res, func(i, j int) bool { return res[i].RSSKB > res[j].RSSKB })
	if len(res) > 250 {
		res = res[:250]
	}
	return res
}
