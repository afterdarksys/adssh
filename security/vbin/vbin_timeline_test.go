package vbin

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/afterdarksys/adssh/security"
)

func TestTimelineReadsVerifiedLedger(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "ledger")
	eng, err := security.NewEngine(security.EngineConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.InitChain(ledger, filepath.Join(dir, "key"), "s"); err != nil {
		t.Fatal(err)
	}
	if err := eng.LogEvent("IDENTITY_OIDC_IMPORT user=alice"); err != nil {
		t.Fatal(err)
	}
	if err := eng.LogEvent("GUARD action=ban addr=192.0.2.1"); err != nil {
		t.Fatal(err)
	}
	var stdout bytes.Buffer
	ctx := keysCtx(t, &stdout)
	if err := eng.DispatchVBin(ctx, timelineBinary{}, []string{"timeline", "--ledger", ledger}); err != nil {
		t.Fatal(err)
	}
	out := stdout.String()
	if !strings.Contains(out, "verified=true") || !strings.Contains(out, "IDENTITY_OIDC_IMPORT") || !strings.Contains(out, "GUARD action=ban") {
		t.Fatalf("stdout=%s", out)
	}
	id := strings.Index(out, "IDENTITY_OIDC_IMPORT")
	ban := strings.Index(out, "GUARD action=ban")
	if id < 0 || ban < id {
		t.Fatalf("order=%s", out)
	}

	raw, err := os.ReadFile(ledger)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)/2] ^= 0x1
	if err := os.WriteFile(ledger, raw, 0600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := eng.DispatchVBin(ctx, timelineBinary{}, []string{"timeline", "--ledger", ledger}); err == nil || stdout.Len() != 0 {
		t.Fatalf("tampered err=%v stdout=%q", err, stdout.String())
	}

	link := filepath.Join(dir, "link")
	if err := os.Symlink(ledger, link); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	if err := eng.DispatchVBin(ctx, timelineBinary{}, []string{"timeline", "--ledger", link}); err == nil || stdout.Len() != 0 {
		t.Fatalf("symlink err=%v stdout=%q", err, stdout.String())
	}
}

func TestTimelineAuditFailurePrintsNothing(t *testing.T) {
	dir := t.TempDir()
	ledger := filepath.Join(dir, "ledger")
	eng, err := security.NewEngine(security.EngineConfig{})
	if err != nil {
		t.Fatal(err)
	}
	if err := eng.InitChain(ledger, filepath.Join(dir, "key"), "s"); err != nil {
		t.Fatal(err)
	}
	if err := eng.LogEvent("IDENTITY_OIDC_IMPORT user=alice"); err != nil {
		t.Fatal(err)
	}
	saved := timelineAudit
	timelineAudit = func(context.Context, string) error { return os.ErrPermission }
	t.Cleanup(func() { timelineAudit = saved })
	var stdout bytes.Buffer
	err = eng.DispatchVBin(keysCtx(t, &stdout), timelineBinary{}, []string{"timeline"})
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("err=%v stdout=%q", err, stdout.String())
	}
}
