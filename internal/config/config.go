package config

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
)

// Manager handles Dual JSON configuration (config.json + config.local.json).
// Base config.json stays clean for Git/updates; local customizations are written
// exclusively to config.local.json and deep-merged at read time.
type Manager struct {
	mu           sync.RWMutex
	baseDir      string
	basePath     string
	localPath    string
	mergedConfig map[string]any
}

// NewManager initializes a Dual JSON Manager rooted at baseDir.
func NewManager(baseDir string) (*Manager, error) {
	m := &Manager{
		baseDir:   baseDir,
		basePath:  filepath.Join(baseDir, "config.json"),
		localPath: filepath.Join(baseDir, "config.local.json"),
	}
	if err := m.Reload(); err != nil {
		return nil, err
	}
	return m, nil
}

// BaseDir returns the toolkit working directory.
func (m *Manager) BaseDir() string {
	return m.baseDir
}

// BasePath returns the full path to config.json.
func (m *Manager) BasePath() string {
	return m.basePath
}

// LocalPath returns the full path to config.local.json.
func (m *Manager) LocalPath() string {
	return m.localPath
}

// HasLocalOverride reports whether config.local.json currently exists.
func (m *Manager) HasLocalOverride() bool {
	info, err := os.Stat(m.localPath)
	return err == nil && !info.IsDir()
}

// Reload reads config.json and merges config.local.json on top of it.
func (m *Manager) Reload() error {
	baseRaw, err := os.ReadFile(m.basePath)
	if err != nil {
		return fmt.Errorf("gagal membaca %s: %w", m.basePath, err)
	}
	baseMap := map[string]any{}
	if err := json.Unmarshal(stripUTF8BOM(baseRaw), &baseMap); err != nil {
		return fmt.Errorf("format config.json tidak valid: %w", err)
	}

	if localRaw, err := os.ReadFile(m.localPath); err == nil {
		trimmed := stripUTF8BOM(localRaw)
		if len(trimmed) > 0 {
			localMap := map[string]any{}
			if err := json.Unmarshal(trimmed, &localMap); err == nil {
				deepMerge(baseMap, localMap)
			}
		}
	}

	m.mu.Lock()
	m.mergedConfig = baseMap
	m.mu.Unlock()
	return nil
}

// Get returns a deep copy of the current merged configuration map.
func (m *Manager) Get() map[string]any {
	m.mu.RLock()
	defer m.mu.RUnlock()
	raw, _ := json.Marshal(m.mergedConfig)
	out := map[string]any{}
	_ = json.Unmarshal(raw, &out)
	return out
}

// SaveLocalOverride deep-merges partial overrides into config.local.json and reloads.
func (m *Manager) SaveLocalOverride(partial map[string]any) error {
	if partial == nil {
		return errors.New("partial override kosong")
	}

	existing := map[string]any{
		"_keterangan": "Override konfigurasi lokal kantor (otomatis diabaikan Git). Hanya bagian yang diubah di GUI yang ditulis di sini.",
	}
	if localRaw, err := os.ReadFile(m.localPath); err == nil {
		trimmed := stripUTF8BOM(localRaw)
		if len(trimmed) > 0 {
			tmp := map[string]any{}
			if err := json.Unmarshal(trimmed, &tmp); err == nil {
				existing = tmp
			}
		}
	}

	deepMerge(existing, partial)

	formatted, err := json.MarshalIndent(existing, "", "  ")
	if err != nil {
		return fmt.Errorf("gagal serialisasi config.local.json: %w", err)
	}
	formatted = append(formatted, '\r', '\n')

	tmpPath := m.localPath + ".tmp"
	if err := os.WriteFile(tmpPath, formatted, 0o644); err != nil {
		return fmt.Errorf("gagal menulis %s: %w", tmpPath, err)
	}
	if err := os.Rename(tmpPath, m.localPath); err != nil {
		_ = os.Remove(m.localPath)
		if err2 := os.Rename(tmpPath, m.localPath); err2 != nil {
			_ = os.Remove(tmpPath)
			return fmt.Errorf("gagal menyimpan config.local.json: %w", err2)
		}
	}

	return m.Reload()
}

func deepMerge(dst, src map[string]any) {
	for k, v := range src {
		srcSub, srcIsMap := v.(map[string]any)
		if srcIsMap {
			if dstSub, dstIsMap := dst[k].(map[string]any); dstIsMap {
				deepMerge(dstSub, srcSub)
				continue
			}
		}
		dst[k] = v
	}
}

func stripUTF8BOM(b []byte) []byte {
	if len(b) >= 3 && b[0] == 0xEF && b[1] == 0xBB && b[2] == 0xBF {
		return b[3:]
	}
	return b
}
