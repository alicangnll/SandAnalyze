package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

const defaultGitHubRepo = "alicangnll/SandAnalyze"

// UpdateStatus represents the current GitHub release check state.
type UpdateStatus struct {
	Status          string `json:"status"` // idle | checking | up_to_date | update_available | offline
	UpdateAvailable bool   `json:"update_available"`
	CurrentVersion  string `json:"current_version"`
	LatestVersion   string `json:"latest_version"`
	LatestTag       string `json:"latest_tag"`
	Repo            string `json:"repo"`
	ReleaseURL      string `json:"release_url"`
	AssetURL        string `json:"asset_url,omitempty"`
	AssetName       string `json:"asset_name,omitempty"`
	ReleaseNotes    string `json:"release_notes"`
	PublishedAt     string `json:"published_at"`
	CheckedAt       int64  `json:"checked_at"`
	Error           string `json:"error,omitempty"`
}

type githubReleaseResp struct {
	TagName     string `json:"tag_name"`
	Name        string `json:"name"`
	HTMLURL     string `json:"html_url"`
	Body        string `json:"body"`
	PublishedAt string `json:"published_at"`
	Assets      []struct {
		Name               string `json:"name"`
		BrowserDownloadURL string `json:"browser_download_url"`
	} `json:"assets"`
}

type updateManager struct {
	mu    sync.RWMutex
	repo  string
	state UpdateStatus
}

var globalUpdater = &updateManager{
	repo: defaultGitHubRepo,
	state: UpdateStatus{
		Status:         "idle",
		CurrentVersion: appVersion,
		LatestVersion:  appVersion,
		Repo:           defaultGitHubRepo,
		ReleaseURL:     "https://github.com/" + defaultGitHubRepo + "/releases",
	},
}

func (u *updateManager) GetStatus() UpdateStatus {
	u.mu.RLock()
	defer u.mu.RUnlock()
	return u.state
}

func parseSemver(v string) []int {
	v = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(v, "v"), "V"))
	parts := strings.FieldsFunc(v, func(r rune) bool { return r < '0' || r > '9' })
	out := make([]int, 0, 4)
	for _, p := range parts {
		if n, err := strconv.Atoi(p); err == nil {
			out = append(out, n)
			if len(out) == 4 {
				break
			}
		}
	}
	if len(out) == 0 {
		return []int{0}
	}
	return out
}

func isNewerVersion(latest, current string) bool {
	a := parseSemver(latest)
	b := parseSemver(current)
	maxLen := len(a)
	if len(b) > maxLen {
		maxLen = len(b)
	}
	for i := 0; i < maxLen; i++ {
		av, bv := 0, 0
		if i < len(a) {
			av = a[i]
		}
		if i < len(b) {
			bv = b[i]
		}
		if av != bv {
			return av > bv
		}
	}
	return false
}

func expectedAssetHint() string {
	switch runtime.GOOS {
	case "windows":
		return fmt.Sprintf("sandacquire-windows-%s", runtime.GOARCH)
	case "darwin":
		return fmt.Sprintf("sandacquire-darwin-%s", runtime.GOARCH)
	default:
		if runtime.GOARCH == "arm" {
			return "sandacquire-android-armv7"
		}
		return "sandacquire-android-arm64"
	}
}

func (u *updateManager) Check(force bool) UpdateStatus {
	u.mu.Lock()
	if !force && u.state.CheckedAt > 0 && time.Now().Unix()-u.state.CheckedAt < 120 {
		st := u.state
		u.mu.Unlock()
		return st
	}
	u.state.Status = "checking"
	repo := u.repo
	u.mu.Unlock()

	client := &http.Client{Timeout: 8 * time.Second}
	url := fmt.Sprintf("https://api.github.com/repos/%s/releases/latest", repo)
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("User-Agent", "SandAcquire/"+appVersion)

	next := UpdateStatus{
		CurrentVersion: appVersion,
		LatestVersion:  appVersion,
		Repo:           repo,
		ReleaseURL:     "https://github.com/" + repo + "/releases",
		CheckedAt:      time.Now().Unix(),
	}

	resp, err := client.Do(req)
	if err != nil {
		next.Status = "offline"
		next.Error = fmt.Sprintf("GitHub unreachable: %v", err)
	} else {
		defer resp.Body.Close()
		if resp.StatusCode != 200 {
			next.Status = "offline"
			next.Error = fmt.Sprintf("GitHub API returned HTTP %d", resp.StatusCode)
		} else {
			var rel githubReleaseResp
			if derr := json.NewDecoder(resp.Body).Decode(&rel); derr != nil {
				next.Status = "offline"
				next.Error = fmt.Sprintf("Invalid GitHub response: %v", derr)
			} else {
				tag := strings.TrimSpace(rel.TagName)
				cleanVer := strings.TrimPrefix(strings.TrimPrefix(tag, "v"), "V")
				if cleanVer != "" {
					next.LatestVersion = cleanVer
					next.LatestTag = tag
				}
				if rel.HTMLURL != "" {
					next.ReleaseURL = rel.HTMLURL
				}
				notes := strings.TrimSpace(rel.Body)
				if notes == "" {
					notes = strings.TrimSpace(rel.Name)
				}
				if len(notes) > 1500 {
					notes = notes[:1500]
				}
				next.ReleaseNotes = notes
				next.PublishedAt = rel.PublishedAt
				next.UpdateAvailable = cleanVer != "" && isNewerVersion(cleanVer, appVersion)
				if next.UpdateAvailable {
					next.Status = "update_available"
				} else {
					next.Status = "up_to_date"
				}
				hint := expectedAssetHint()
				for _, a := range rel.Assets {
					if strings.Contains(strings.ToLower(a.Name), hint) {
						next.AssetName = a.Name
						next.AssetURL = a.BrowserDownloadURL
						break
					}
				}
			}
		}
	}

	u.mu.Lock()
	u.state = next
	u.mu.Unlock()
	return next
}
