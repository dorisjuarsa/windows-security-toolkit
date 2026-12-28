package updater

import (
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	// CurrentVersion is the running toolkit version.
	CurrentVersion = "3.0.3"
	// DefaultManifestURL points to the public GitHub version.json manifest.
	DefaultManifestURL = "https://raw.githubusercontent.com/dorisjuarsa/windows-security-toolkit/main/win-client-hardening/version.json"
	// DefaultExeURL points to the portable WindowsSecurityToolkit.exe artifact.
	DefaultExeURL = "https://github.com/dorisjuarsa/windows-security-toolkit/raw/main/dist/WindowsSecurityToolkit.exe"
	// DefaultRepoURL points to the public GitHub repository.
	DefaultRepoURL = "https://github.com/dorisjuarsa/windows-security-toolkit"

	maxDownloadBytes = 60 * 1024 * 1024 // 60 MB safety limit
)

// Manifest matches win-client-hardening/version.json.
type Manifest struct {
	Version        string   `json:"version"`
	ReleasedAt     string   `json:"released_at"`
	RepoURL        string   `json:"repo_url"`
	DownloadURL    string   `json:"download_url"`
	DownloadZipURL string   `json:"download_zip_url"`
	ChangelogURL   string   `json:"changelog_url"`
	ExeURL         string   `json:"exe_url"`
	ExeSHA256      string   `json:"exe_sha256"`
	Highlights     []string `json:"highlights"`
}

// Status represents the cached version-check state exposed to the Web UI.
type Status struct {
	CurrentVersion string   `json:"current_version"`
	LatestVersion  string   `json:"latest_version,omitempty"`
	State          string   `json:"state"` // "checking", "latest", "update_available", "offline"
	ReleasedAt     string   `json:"released_at,omitempty"`
	RepoURL        string   `json:"repo_url"`
	DownloadURL    string   `json:"download_url"`
	ChangelogURL   string   `json:"changelog_url"`
	ExeURL         string   `json:"exe_url,omitempty"`
	ExeSHA256      string   `json:"exe_sha256,omitempty"`
	Highlights     []string `json:"highlights,omitempty"`
	CheckedAt      string   `json:"checked_at,omitempty"`
	Message        string   `json:"message,omitempty"`
}

// Checker performs non-blocking TLS 1.2+ version scans with a strict 3-second timeout.
type Checker struct {
	mu             sync.RWMutex
	currentVersion string
	manifestURL    string
	client         *http.Client
	status         Status
}

// New creates a version Checker.
func New(currentVersion, manifestURL string) *Checker {
	if strings.TrimSpace(currentVersion) == "" {
		currentVersion = CurrentVersion
	}
	if strings.TrimSpace(manifestURL) == "" {
		manifestURL = DefaultManifestURL
	}

	transport := &http.Transport{
		TLSClientConfig: &tls.Config{
			MinVersion: tls.VersionTLS12,
		},
	}

	return &Checker{
		currentVersion: currentVersion,
		manifestURL:    manifestURL,
		client: &http.Client{
			Timeout:   3 * time.Second,
			Transport: transport,
		},
		status: Status{
			CurrentVersion: currentVersion,
			State:          "checking",
			RepoURL:        DefaultRepoURL,
			DownloadURL:    DefaultRepoURL + "/releases",
			ChangelogURL:   DefaultRepoURL + "/blob/main/win-client-hardening/CHANGELOG.md",
			Message:        "Memindai versi terbaru...",
		},
	}
}

// CheckAsync triggers a non-blocking version check in a goroutine.
func (c *Checker) CheckAsync() {
	go func() {
		_ = c.CheckNow()
	}()
}

// CheckNow fetches remote version.json with cache-busting and updates cached status.
func (c *Checker) CheckNow() Status {
	now := time.Now().Format("2006-01-02 15:04:05")

	fetchURL := c.manifestURL
	sep := "?"
	if strings.Contains(fetchURL, "?") {
		sep = "&"
	}
	fetchURL = fmt.Sprintf("%s%st=%d", fetchURL, sep, time.Now().Unix())

	req, err := http.NewRequest(http.MethodGet, fetchURL, nil)
	if err != nil {
		return c.setOffline(now, fmt.Sprintf("URL manifest tidak valid: %v", err))
	}
	req.Header.Set("User-Agent", "WindowsSecurityToolkit/"+c.currentVersion)
	req.Header.Set("Cache-Control", "no-cache")

	resp, err := c.client.Do(req)
	if err != nil {
		return c.setOffline(now, "Tidak terhubung ke internet / GitHub tidak terjangkau (timeout 3 detik)")
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return c.setOffline(now, fmt.Sprintf("Server manifest merespons HTTP %d", resp.StatusCode))
	}

	var mf Manifest
	if err := json.NewDecoder(resp.Body).Decode(&mf); err != nil {
		return c.setOffline(now, fmt.Sprintf("Format version.json tidak valid: %v", err))
	}
	if strings.TrimSpace(mf.Version) == "" {
		return c.setOffline(now, "version.json tidak memuat nomor versi")
	}

	repoURL := strings.TrimSpace(mf.RepoURL)
	if repoURL == "" {
		repoURL = DefaultRepoURL
	}
	dlURL := strings.TrimSpace(mf.DownloadURL)
	if dlURL == "" {
		dlURL = strings.TrimSpace(mf.DownloadZipURL)
	}
	if dlURL == "" {
		dlURL = repoURL + "/releases"
	}
	clURL := strings.TrimSpace(mf.ChangelogURL)
	if clURL == "" {
		clURL = repoURL + "/blob/main/win-client-hardening/CHANGELOG.md"
	}
	exeURL := strings.TrimSpace(mf.ExeURL)
	if exeURL == "" {
		exeURL = DefaultExeURL
	}

	st := Status{
		CurrentVersion: c.currentVersion,
		LatestVersion:  strings.TrimPrefix(strings.TrimSpace(mf.Version), "v"),
		ReleasedAt:     mf.ReleasedAt,
		RepoURL:        repoURL,
		DownloadURL:    dlURL,
		ChangelogURL:   clURL,
		ExeURL:         exeURL,
		ExeSHA256:      strings.ToLower(strings.TrimSpace(mf.ExeSHA256)),
		Highlights:     mf.Highlights,
		CheckedAt:      now,
	}

	if CompareVersions(st.LatestVersion, c.currentVersion) > 0 {
		st.State = "update_available"
		st.Message = fmt.Sprintf("Versi baru v%s tersedia (saat ini v%s)", st.LatestVersion, c.currentVersion)
	} else {
		st.State = "latest"
		st.Message = fmt.Sprintf("Toolkit v%s sudah paling baru", c.currentVersion)
	}

	c.mu.Lock()
	c.status = st
	c.mu.Unlock()
	return st
}

func (c *Checker) setOffline(checkedAt, msg string) Status {
	st := Status{
		CurrentVersion: c.currentVersion,
		State:          "offline",
		RepoURL:        DefaultRepoURL,
		DownloadURL:    DefaultRepoURL + "/releases",
		ChangelogURL:   DefaultRepoURL + "/blob/main/win-client-hardening/CHANGELOG.md",
		CheckedAt:      checkedAt,
		Message:        msg,
	}
	c.mu.Lock()
	c.status = st
	c.mu.Unlock()
	return st
}

// Status returns a snapshot of the last version check result.
func (c *Checker) Status() Status {
	c.mu.RLock()
	defer c.mu.RUnlock()
	cp := c.status
	cp.Highlights = append([]string(nil), c.status.Highlights...)
	return cp
}

// DownloadAndVerifyExe downloads a Windows PE binary and verifies its MZ header & SHA-256 checksum.
func DownloadAndVerifyExe(exeURL, expectedSHA256 string) ([]byte, error) {
	u := strings.TrimSpace(exeURL)
	if u == "" {
		return nil, errors.New("URL unduhan executable kosong")
	}

	client := &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: &tls.Config{
				MinVersion: tls.VersionTLS12,
			},
		},
	}

	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return nil, fmt.Errorf("URL unduhan tidak valid: %w", err)
	}
	req.Header.Set("User-Agent", "WindowsSecurityToolkit/"+CurrentVersion)

	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("gagal mengunduh update: %w", err)
	}
	defer resp.Body.Close()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("server unduhan merespons HTTP %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxDownloadBytes+1))
	if err != nil {
		return nil, fmt.Errorf("gagal membaca file unduhan: %w", err)
	}
	if len(data) > maxDownloadBytes {
		return nil, errors.New("ukuran file update melebihi batas keamanan 60 MB")
	}
	if len(data) < 4096 || data[0] != 'M' || data[1] != 'Z' {
		return nil, errors.New("file yang diunduh bukan executable Windows yang valid (header PE MZ salah)")
	}

	exp := strings.ToLower(strings.TrimSpace(expectedSHA256))
	if exp != "" {
		sum := sha256.Sum256(data)
		actual := hex.EncodeToString(sum[:])
		if actual != exp {
			return nil, fmt.Errorf("verifikasi SHA-256 gagal (diharapkan %s, diterima %s)", exp[:12], actual[:12])
		}
	}

	return data, nil
}

// CompareVersions compares two semantic version strings (a > b => 1, a < b => -1, equal => 0).
func CompareVersions(a, b string) int {
	pa := parseSemver(a)
	pb := parseSemver(b)
	for i := 0; i < 3; i++ {
		if pa[i] > pb[i] {
			return 1
		}
		if pa[i] < pb[i] {
			return -1
		}
	}
	return 0
}

func parseSemver(v string) [3]int {
	v = strings.TrimPrefix(strings.TrimSpace(v), "v")
	if idx := strings.IndexAny(v, "-+"); idx >= 0 {
		v = v[:idx]
	}
	parts := strings.Split(v, ".")
	var out [3]int
	for i := 0; i < 3 && i < len(parts); i++ {
		if n, err := strconv.Atoi(strings.TrimSpace(parts[i])); err == nil {
			out[i] = n
		}
	}
	return out
}
