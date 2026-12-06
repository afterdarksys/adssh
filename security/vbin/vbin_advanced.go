package vbin

import "github.com/afterdarksys/adssh/security"

func init() {
	security.Register(pickBinary{})
	security.Register(navBinary{})
	for _, name := range []string{"from", "where", "select", "to"} {
		security.Register(structuredBinary{name: name})
	}
	security.Register(whyBinary{})
	security.Register(runbookBinary{})
	security.Register(parBinary{})
}
