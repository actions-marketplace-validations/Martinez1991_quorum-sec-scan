package cache

import (
	"os"
	"path/filepath"
	"testing"
)

func TestStoreIgnoresIncompatibleSchema(t *testing.T) {
	path := filepath.Join(t.TempDir(), "aliases.json")
	// A file from a future/legacy schema must be ignored, not mis-parsed.
	if err := os.WriteFile(path, []byte(`{"schemaVersion":999,"data":{"GHSA-x":"CVE-9"}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := Open(path); s.Len() != 0 {
		t.Errorf("incompatible schema should load empty, got Len=%d", s.Len())
	}
	// A legacy flat map (no envelope) is also ignored gracefully.
	if err := os.WriteFile(path, []byte(`{"GHSA-x":"CVE-9"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if s := Open(path); s.Len() != 0 {
		t.Errorf("legacy flat cache should load empty, got Len=%d", s.Len())
	}
}

func TestStorePutGetPersist(t *testing.T) {
	path := filepath.Join(t.TempDir(), "sub", "aliases.json")

	s := Open(path) // parent dir does not exist yet; Put must create it
	if _, ok := s.Get("GHSA-x"); ok {
		t.Fatal("empty store should miss")
	}
	s.Put("GHSA-x", "CVE-1")
	if v, ok := s.Get("GHSA-x"); !ok || v != "CVE-1" {
		t.Fatalf("Get = %q,%v", v, ok)
	}

	// Reopen from disk: the value must persist.
	s2 := Open(path)
	if v, ok := s2.Get("GHSA-x"); !ok || v != "CVE-1" {
		t.Fatalf("persisted Get = %q,%v", v, ok)
	}
	if s2.Len() != 1 {
		t.Errorf("Len = %d, want 1", s2.Len())
	}
}

func TestStoreNilAndEmptyPathSafe(t *testing.T) {
	var s *Store
	s.Put("a", "b") // must not panic on nil
	if _, ok := s.Get("a"); ok {
		t.Error("nil store should miss")
	}

	mem := Open("") // empty path = in-memory only, no disk
	mem.Put("a", "b")
	if v, ok := mem.Get("a"); !ok || v != "b" {
		t.Fatalf("in-memory Get = %q,%v", v, ok)
	}
}
