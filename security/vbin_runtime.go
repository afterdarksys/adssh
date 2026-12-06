package security

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"

	"github.com/afterdarksys/adssh/internal/sys"
)

type governedCommand struct {
	Args          []string
	Dir           string
	Env           map[string]string
	UnsetEnv      []string
	Stdin         io.Reader
	ExtraFiles    []*os.File
	MaxOutput     int
	Lease         *LeaseClaim
	Agent         *AgentClaim
	Preauthorized bool
}

type CommandResult struct {
	ExitCode int
	Stdout   []byte
	Stderr   []byte
}

// GovernedRequest is a child command for RunGoverned. It cannot skip the
// policy gate or replace the executor.
type GovernedRequest struct {
	Args  []string
	Dir   string
	Stdin io.Reader
}

// RunGoverned runs a child command through the same policy gate as a typed
// command, then dispatches it to a virtual binary or the host. The gate does
// not read values from ctx; ctx bounds the child once it runs.
func (e *Engine) RunGoverned(ctx context.Context, sessionID string, req GovernedRequest) (CommandResult, error) {
	return e.runGovernedCommand(ctx, sessionID, governedCommand{Args: req.Args, Dir: req.Dir, Stdin: req.Stdin}, nil)
}

type governedExecutor func(context.Context, governedCommand) (CommandResult, error)

func (e *Engine) runGovernedCommand(ctx context.Context, sessionID string, command governedCommand, executor governedExecutor) (CommandResult, error) {
	if len(command.Args) == 0 || command.Args[0] == "" {
		return CommandResult{}, fmt.Errorf("adssh: child command is empty")
	}
	if err := refuseTypedInternal(command.Args); err != nil {
		return CommandResult{}, err
	}
	if !command.Preauthorized {
		if err := e.gateCommandWithExtra(e.restricted, command.Args, sessionID, PolicyContextExtra{
			Lease: command.Lease,
			Agent: command.Agent,
		}); err != nil {
			return CommandResult{}, err
		}
	}
	if vb, ok := e.Lookup(command.Args[0]); ok {
		return CommandResult{}, e.DispatchVBin(ctx, vb, command.Args)
	}
	if executor == nil {
		executor = func(ctx context.Context, command governedCommand) (CommandResult, error) {
			return executeExternalCommand(ctx, sessionID, command)
		}
	}
	return executor(ctx, command)
}

func executeExternalCommand(ctx context.Context, sessionID string, command governedCommand) (CommandResult, error) {
	cmd := exec.CommandContext(ctx, command.Args[0], command.Args[1:]...)
	cmd.Dir = command.Dir
	cmd.Stdin = command.Stdin
	cmd.ExtraFiles = command.ExtraFiles
	base := os.Environ()
	if session := sys.GetSession(sessionID); session != nil {
		base = session.Environ()
	}
	cmd.Env = overlayEnvironment(base, command.Env, command.UnsetEnv)
	if err := sys.PrepareChild(cmd, sys.GetSession(sessionID)); err != nil {
		return CommandResult{}, err
	}

	limit := command.MaxOutput
	if limit <= 0 {
		limit = 4 << 20
	}
	stdout := &limitedBuffer{limit: limit}
	stderr := &limitedBuffer{limit: limit}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	result := CommandResult{Stdout: stdout.Bytes(), Stderr: stderr.Bytes()}
	if ctx.Err() != nil {
		return result, ctx.Err()
	}
	if exitErr, ok := err.(*exec.ExitError); ok {
		result.ExitCode = exitErr.ExitCode()
	} else if err != nil {
		return result, err
	}
	return result, nil
}

type limitedBuffer struct {
	buffer bytes.Buffer
	limit  int
}

func (b *limitedBuffer) Write(p []byte) (int, error) {
	original := len(p)
	remaining := b.limit - b.buffer.Len()
	if remaining <= 0 {
		return original, nil
	}
	if len(p) > remaining {
		p = p[:remaining]
	}
	_, _ = b.buffer.Write(p)
	return original, nil
}

func (b *limitedBuffer) Bytes() []byte { return append([]byte(nil), b.buffer.Bytes()...) }

func overlayEnvironment(base []string, overlay map[string]string, unset []string) []string {
	if len(overlay) == 0 && len(unset) == 0 {
		return append([]string(nil), base...)
	}
	removed := make(map[string]struct{}, len(overlay)+len(unset))
	for key := range overlay {
		removed[key] = struct{}{}
	}
	for _, key := range unset {
		removed[key] = struct{}{}
	}
	out := make([]string, 0, len(base)+len(overlay))
	for _, entry := range base {
		key, _, _ := strings.Cut(entry, "=")
		if _, remove := removed[key]; !remove {
			out = append(out, entry)
		}
	}
	keys := make([]string, 0, len(overlay))
	for key := range overlay {
		keys = append(keys, key)
	}
	sort.Strings(keys)
	for _, key := range keys {
		out = append(out, key+"="+overlay[key])
	}
	return out
}
