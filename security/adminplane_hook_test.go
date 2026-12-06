package security

import (
	"context"
	"testing"
)

func TestMutationBlockedIsOffWithoutQuarantine(t *testing.T) {
	t.Setenv("ADSSH_QUARANTINE", "")
	t.Setenv("ADSSH_QUARANTINE_FILE", "")
	if MutationBlocked(context.Background()) {
		t.Fatal("MutationBlocked")
	}
}
