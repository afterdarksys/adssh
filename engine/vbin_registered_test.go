package engine

import (
	"testing"

	"github.com/afterdarksys/adssh/security"
)

func TestToolVBinsRegistered(t *testing.T) {
	// One command from each corner of security/vbin. They are all missing
	// when the blank import of security/vbin is dropped.
	for _, name := range []string{"help", "from", "pick", "watch", "timeline"} {
		if _, ok := security.Lookup(name); !ok {
			t.Errorf("virtual binary %q is not registered; is security/vbin imported?", name)
		}
	}
}
