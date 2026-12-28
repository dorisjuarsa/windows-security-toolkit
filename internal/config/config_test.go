package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestDualJsonDeepMerge(t *testing.T) {
	dir := t.TempDir()
	base := `{"metadata":{"version":"3.0.0"},"chrome_policy":{"mode":"whitelist_only","apply_to_operators_only":true,"url_allowlist":["accurate.id"]}}`
	if err := os.WriteFile(filepath.Join(dir, "config.json"), []byte(base), 0o644); err != nil {
		t.Fatal(err)
	}

	mgr, err := NewManager(dir)
	if err != nil {
		t.Fatalf("NewManager failed: %v", err)
	}
	if mgr.HasLocalOverride() {
		t.Fatal("expected HasLocalOverride=false initially")
	}

	if err := mgr.SaveLocalOverride(map[string]any{
		"chrome_policy": map[string]any{
			"url_allowlist": []string{"accurate.id", "lis.klinik.local"},
		},
	}); err != nil {
		t.Fatalf("SaveLocalOverride failed: %v", err)
	}

	if !mgr.HasLocalOverride() {
		t.Fatal("expected HasLocalOverride=true after save")
	}
	merged := mgr.Get()
	chr := merged["chrome_policy"].(map[string]any)
	if chr["apply_to_operators_only"] != true {
		t.Fatal("expected base apply_to_operators_only=true to be preserved after partial merge")
	}
	urls := chr["url_allowlist"].([]any)
	if len(urls) != 2 || urls[1] != "lis.klinik.local" {
		t.Fatalf("unexpected url_allowlist: %#v", urls)
	}
}
