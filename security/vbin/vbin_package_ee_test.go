//go:build ee

package vbin

import (
	"context"
	"testing"

	"github.com/afterdarksys/adssh/security"
)

func TestPackageRefusedInRecoverAndQuarantine(t *testing.T) {
	t.Setenv("ADSSH_QUARANTINE", "")
	err := packageBinary{}.Run(security.WithRecover(context.Background()), []string{"package", "list"})
	if err == nil || err.Error() != "package: refused" {
		t.Fatalf("recover: got %v, want package: refused", err)
	}
	t.Setenv("ADSSH_QUARANTINE", "1")
	err = packageBinary{}.Run(context.Background(), []string{"package", "list"})
	if err == nil || err.Error() != "package: refused" {
		t.Fatalf("quarantine: got %v, want package: refused", err)
	}
}
