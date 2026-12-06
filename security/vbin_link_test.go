package security_test

// The tool vbins live in security/vbin, which imports security, so internal
// tests cannot import it. This external test file links it into the test
// binary so shell tests that run help, history, fc and why get the real
// commands.
import _ "github.com/afterdarksys/adssh/security/vbin"
