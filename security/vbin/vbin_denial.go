package vbin

import (
	"context"
	"encoding/json"
	"fmt"

	"mvdan.cc/sh/v3/interp"

	"github.com/afterdarksys/adssh/security"
)

type denialBinary struct{}

func (denialBinary) Name() string { return "??" }
func (denialBinary) Description() string {
	return "Explain the last command denial for this session"
}
func (denialBinary) Usage() string { return "?? [--json]" }

func (denialBinary) Run(ctx context.Context, args []string) error {
	hc := interp.HandlerCtx(ctx)
	jsonOutput := false
	for _, arg := range args[1:] {
		switch arg {
		case "--json":
			jsonOutput = true
		default:
			return fmt.Errorf("??: unknown option %q", arg)
		}
	}
	explanation, ok := security.EngineOrDefault(ctx).LastDenial(security.SessionIDFromContext(ctx))
	if !ok {
		fmt.Fprintln(hc.Stdout, "No denied command recorded for this session.")
		return nil
	}
	if jsonOutput {
		encoder := json.NewEncoder(hc.Stdout)
		encoder.SetIndent("", "  ")
		return encoder.Encode(explanation)
	}
	security.PrintCommandExplanation(hc.Stdout, explanation)
	return nil
}

func init() { security.Register(denialBinary{}) }
