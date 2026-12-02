package security

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWatchBaseline(t *testing.T) {
	dir := t.TempDir()
	store := filepath.Join(dir, "store")
	t.Setenv("ADSSH_BASELINE_DIR", store)
	file := filepath.Join(dir, "notes.txt")
	if err := os.WriteFile(file, []byte("one"), 0600); err != nil {
		t.Fatal(err)
	}
	ctx := keysCtx(t, &bytes.Buffer{})
	if err := (watchBinary{}).Run(ctx, []string{"watch", "baseline", "set", file}); err != nil {
		t.Fatal(err)
	}
	if err := (watchBinary{}).Run(ctx, []string{"watch", "baseline", "set", file}); err == nil {
		t.Fatal("second set replaced the baseline")
	}
	var stdout bytes.Buffer
	if err := (watchBinary{}).Run(keysCtx(t, &stdout), []string{"watch", "baseline", "check", file}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), "match=true") {
		t.Fatalf("check=%s", stdout.String())
	}
	if err := os.WriteFile(file, []byte("two"), 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	err := (watchBinary{}).Run(keysCtx(t, &stdout), []string{"watch", "baseline", "check", file})
	if err == nil || !strings.Contains(stdout.String(), "match=false") {
		t.Fatalf("err=%v stdout=%s", err, stdout.String())
	}
	before, err := os.ReadFile(baselineStoreFile(t, store))
	if err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := (watchBinary{}).Run(keysCtx(t, &stdout), []string{"watch", "baseline", "rebaseline", file}); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := (watchBinary{}).Run(keysCtx(t, &stdout), []string{"watch", "baseline", "history", file}); err != nil {
		t.Fatal(err)
	}
	if strings.Count(stdout.String(), "sha256=") != 2 {
		t.Fatalf("history=%s", stdout.String())
	}
	if bytes.Equal(before, mustBaseline(t, store)) {
		t.Fatal("rebaseline left the record unchanged")
	}

	link := filepath.Join(dir, "linkstore")
	if err := os.Symlink(store, link); err != nil {
		t.Fatal(err)
	}
	t.Setenv("ADSSH_BASELINE_DIR", link)
	if err := (watchBinary{}).Run(ctx, []string{"watch", "baseline", "check", file}); err == nil {
		t.Fatal("followed a symlink store")
	}

	t.Setenv("ADSSH_BASELINE_DIR", store)
	saved := baselineAudit
	baselineAudit = func(string) error { return os.ErrPermission }
	t.Cleanup(func() { baselineAudit = saved })
	stamp := mustBaseline(t, store)
	stdout.Reset()
	if err := (watchBinary{}).Run(keysCtx(t, &stdout), []string{"watch", "baseline", "rebaseline", file}); err == nil || stdout.Len() != 0 {
		t.Fatalf("audit err=%v stdout=%q", err, stdout.String())
	}
	if !bytes.Equal(stamp, mustBaseline(t, store)) {
		t.Fatal("failed audit rewrote the baseline")
	}
	baselineAudit = saved

	record := baselineStoreFile(t, store)
	raw := mustBaseline(t, store)
	if !bytes.Contains(raw, []byte(file)) {
		t.Fatal("record does not name the file")
	}
	if err := os.WriteFile(record, bytes.Replace(raw, []byte(file), []byte(file+"-other"), 1), 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := (watchBinary{}).Run(keysCtx(t, &stdout), []string{"watch", "baseline", "check", file}); err == nil || stdout.Len() != 0 {
		t.Fatalf("tampered path err=%v stdout=%q", err, stdout.String())
	}
}

func baselineStoreFile(t *testing.T, store string) string {
	t.Helper()
	entries, err := os.ReadDir(store)
	if err != nil {
		t.Fatal(err)
	}
	var name string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".json") {
			if name != "" {
				t.Fatal("more than one baseline record")
			}
			name = entry.Name()
		}
	}
	if name == "" {
		t.Fatal("no baseline record")
	}
	return filepath.Join(store, name)
}

func mustBaseline(t *testing.T, store string) []byte {
	t.Helper()
	b, err := os.ReadFile(baselineStoreFile(t, store))
	if err != nil {
		t.Fatal(err)
	}
	return b
}
