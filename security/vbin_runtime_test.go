package security

import (
	"context"
	"os"
	"strings"
	"testing"

	"mvdan.cc/sh/v3/interp"
	"mvdan.cc/sh/v3/syntax"
)

func TestGovernedCommandDenialNeverReachesExecutor(t *testing.T) {
	eng, err := NewEngine(EngineConfig{PolicySource: []byte(`
package adssh
authz := {"allow": false, "deny_reason": "blocked by test"}
`)})
	if err != nil {
		t.Fatal(err)
	}
	called := false
	executor := func(context.Context, governedCommand) (CommandResult, error) {
		called = true
		return CommandResult{}, nil
	}

	_, err = eng.runGovernedCommand(context.Background(), "", governedCommand{Args: []string{"dangerous"}}, executor)
	if err == nil || !strings.Contains(err.Error(), "blocked by test") {
		t.Fatalf("expected policy denial, got %v", err)
	}
	if called {
		t.Fatal("denied child command reached executor")
	}
}

type runtimeTestBinary struct{ ran *bool }

func (runtimeTestBinary) Name() string        { return "runtime-child-vbin" }
func (runtimeTestBinary) Description() string { return "test child" }
func (runtimeTestBinary) Usage() string       { return "runtime-child-vbin" }
func (v runtimeTestBinary) Run(context.Context, []string) error {
	*v.ran = true
	return nil
}

func TestGovernedCommandCanDispatchRegisteredVBin(t *testing.T) {
	eng, err := NewEngine(EngineConfig{})
	if err != nil {
		t.Fatal(err)
	}
	ran := false
	eng.Register(runtimeTestBinary{ran: &ran})
	runner, err := interp.New(interp.ExecHandler(func(ctx context.Context, _ []string) error {
		_, err := eng.runGovernedCommand(ctx, "", governedCommand{Args: []string{"runtime-child-vbin"}}, nil)
		return err
	}))
	if err != nil {
		t.Fatal(err)
	}
	file, err := syntax.NewParser().Parse(strings.NewReader("parent"), "")
	if err != nil {
		t.Fatal(err)
	}
	if err := runner.Run(context.Background(), file); err != nil {
		t.Fatal(err)
	}
	if !ran {
		t.Fatal("registered child VBIN was not dispatched")
	}
}

func TestGovernedCommandBoundsCapturedOutput(t *testing.T) {
	eng, err := NewEngine(EngineConfig{})
	if err != nil {
		t.Fatal(err)
	}
	result, err := eng.runGovernedCommand(context.Background(), "", governedCommand{
		Args:      []string{"/usr/bin/printf", "abcdef"},
		MaxOutput: 3,
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if string(result.Stdout) != "abc" {
		t.Fatalf("bounded stdout = %q, want abc", result.Stdout)
	}
}

// RunGoverned is the exported path for packages outside security. It must
// refuse a denied command and an empty command before anything runs.
func TestRunGovernedFailsClosed(t *testing.T) {
	eng, err := NewEngine(EngineConfig{PolicySource: []byte(`
package adssh
authz := {"allow": false, "deny_reason": "blocked by test"}
`)})
	if err != nil {
		t.Fatal(err)
	}
	marker := t.TempDir() + "/ran"
	_, err = eng.RunGoverned(context.Background(), "", GovernedRequest{Args: []string{"touch", marker}})
	if err == nil || !strings.Contains(err.Error(), "blocked by test") {
		t.Fatalf("expected policy denial, got %v", err)
	}
	if _, statErr := os.Stat(marker); statErr == nil {
		t.Fatal("denied command ran")
	}
	if _, err := eng.RunGoverned(context.Background(), "", GovernedRequest{}); err == nil {
		t.Fatal("empty command was accepted")
	}
}

// Two extension keys never share state, even with the same name.
func TestExtensionKeysDoNotCollide(t *testing.T) {
	eng, err := NewEngine(EngineConfig{})
	if err != nil {
		t.Fatal(err)
	}
	a, b := NewExtensionKey("same"), NewExtensionKey("same")
	va := eng.Extension(a, func() any { return new(int) })
	vb := eng.Extension(b, func() any { return new(int) })
	if va == vb {
		t.Fatal("distinct keys returned the same state")
	}
	if eng.Extension(a, func() any { t.Fatal("create ran twice"); return nil }) != va {
		t.Fatal("same key returned different state")
	}
}
