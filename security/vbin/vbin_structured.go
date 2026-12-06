package vbin

import (
	"context"
	"fmt"
	"strings"

	"mvdan.cc/sh/v3/interp"

	"github.com/afterdarksys/adssh/security"
)

type structuredBinary struct{ name string }

func (b structuredBinary) Name() string { return b.name }
func (b structuredBinary) Description() string {
	switch b.name {
	case "from":
		return "Decode JSON, JSONL, CSV, YAML, or struct-shaped JSON into a JSONL stream"
	case "where":
		return "Filter JSONL records with a Starlark predicate"
	case "select":
		return "Project fields from JSONL records"
	case "to":
		return "Encode JSONL records as JSON, JSONL, CSV, YAML, struct-shaped JSON, or a table"
	default:
		return "Structured data pipeline command"
	}
}
func (b structuredBinary) Usage() string {
	switch b.name {
	case "from":
		return "from <json|jsonl|ndjson|csv|yaml|struct> [field:type,...]"
	case "where":
		return "where <starlark-expression-using-row>"
	case "select":
		return "select <field[,field...]>"
	case "to":
		return "to <json|jsonl|ndjson|csv|table|yaml|struct> [field:type,...]"
	default:
		return b.name
	}
}

func (b structuredBinary) Run(ctx context.Context, args []string) error {
	hc := interp.HandlerCtx(ctx)
	switch b.name {
	case "from":
		spec, err := structuredSpec(args, "from")
		if err != nil {
			return err
		}
		return security.StructuredFrom(hc.Stdin, hc.Stdout, args[1], spec)
	case "where":
		if len(args) < 2 {
			return fmt.Errorf("where: usage: %s", b.Usage())
		}
		return security.StructuredWhere(hc.Stdin, hc.Stdout, strings.Join(args[1:], " "))
	case "select":
		if len(args) != 2 {
			return fmt.Errorf("select: usage: %s", b.Usage())
		}
		return security.StructuredSelect(hc.Stdin, hc.Stdout, strings.Split(args[1], ","))
	case "to":
		spec, err := structuredSpec(args, "to")
		if err != nil {
			return err
		}
		return security.StructuredTo(hc.Stdin, hc.Stdout, args[1], spec)
	default:
		return fmt.Errorf("structured: unsupported command %q", b.name)
	}
}

func structuredSpec(args []string, command string) (string, error) {
	usage := structuredBinary{name: command}.Usage()
	if len(args) < 2 || len(args) > 3 {
		return "", fmt.Errorf("%s: usage: %s", command, usage)
	}
	if len(args) == 3 && strings.ToLower(args[1]) != "struct" {
		return "", fmt.Errorf("%s: usage: %s", command, usage)
	}
	if len(args) == 3 {
		return args[2], nil
	}
	return "", nil
}
