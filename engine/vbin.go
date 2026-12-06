package engine

// The tool virtual binaries (security/vbin) register themselves from init.
// security cannot import them (cycle), so every entry point that dispatches
// commands imports them here.
import _ "github.com/afterdarksys/adssh/security/vbin"
