package vbin

import (
	"testing"

	"github.com/afterdarksys/adssh/security"
)

// TestEveryToolVBinRegistered fails when a command in this package stops
// registering itself.
func TestEveryToolVBinRegistered(t *testing.T) {
	for _, name := range []string{
		"??", "fc", "filter", "from", "guard", "help", "history", "image",
		"keys", "log", "nav", "package", "par", "pcap", "pick", "proc",
		"runbook", "select", "stty", "timeline", "to", "userland", "vbins",
		"watch", "where", "why",
	} {
		if _, ok := security.Lookup(name); !ok {
			t.Errorf("virtual binary %q is not registered", name)
		}
	}
}
