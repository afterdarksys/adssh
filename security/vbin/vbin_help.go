package vbin

import (
	"context"
	"fmt"
	"os"
	"strings"

	"github.com/afterdarksys/adssh/internal/sys"
	"github.com/afterdarksys/adssh/security"

	"mvdan.cc/sh/v3/interp"
)

// ── ANSI helpers ─────────────────────────────────────────────────────────────

func bold(s string) string      { return ansiBold + s + ansiReset }
func boldCyan(s string) string  { return ansiBoldCyan + s + ansiReset }
func boldWhite(s string) string { return ansiBoldWhite + s + ansiReset }
func header(s string) string    { return ansiBoldUnder + s + ansiReset }

// highlightMatch wraps the first occurrence of query in s with bold ANSI codes.
func highlightMatch(s, query string) string {
	if query == "" {
		return s
	}
	lc := strings.ToLower(s)
	lq := strings.ToLower(query)
	idx := strings.Index(lc, lq)
	if idx < 0 {
		return s
	}
	return s[:idx] + ansiBold + s[idx:idx+len(query)] + ansiReset + s[idx+len(query):]
}

// ── Terminal width ────────────────────────────────────────────────────────────

func termWidth() int {
	_, cols, err := sys.GetTerminalSize(int(os.Stdin.Fd()))
	if err != nil || cols <= 0 {
		return 80
	}
	return cols
}

// wrapCommaList joins names with commas and wraps at width. It does not drop
// names. A width under 20 is treated as 20 so a narrow terminal still prints
// every name.
func wrapCommaList(names []string, width int) []string {
	if width < 20 {
		width = 20
	}
	var lines []string
	var b strings.Builder
	for i, name := range names {
		piece := name
		if i < len(names)-1 {
			piece += ", "
		}
		if b.Len() > 0 && b.Len()+len(piece) > width {
			lines = append(lines, strings.TrimRight(b.String(), " "))
			b.Reset()
		}
		b.WriteString(piece)
	}
	if b.Len() > 0 {
		lines = append(lines, b.String())
	}
	return lines
}

// ── helpBinary ────────────────────────────────────────────────────────────────

type helpBinary struct{}

func (helpBinary) Name() string { return "help" }
func (helpBinary) Description() string {
	return "Built-in help system — topics, search, and examples"
}
func (helpBinary) Usage() string {
	return "help [<topic> | search <kw> | list [cat] | categories | examples <topic>]"
}

func (helpBinary) Run(ctx context.Context, args []string) error {
	// Refresh VBIN entries every invocation so dynamic VBINs are always included.
	security.PopulateVBINHelp()

	hc := interp.HandlerCtx(ctx)
	w := hc.Stdout

	if len(args) < 2 {
		return helpWelcome(w)
	}

	switch strings.ToLower(args[1]) {
	case "search":
		if len(args) < 3 {
			fmt.Fprintln(w, "Usage: help search <keyword>")
			return nil
		}
		return helpSearch(w, args[2])

	case "list":
		cat := ""
		if len(args) >= 3 {
			cat = args[2]
		}
		return helpList(w, cat)

	case "categories":
		return helpCategories(w)

	case "examples":
		if len(args) < 3 {
			fmt.Fprintln(w, "Usage: help examples <topic>")
			return nil
		}
		return helpExamples(w, args[2])

	default:
		return helpTopic(w, args[1])
	}
}

func init() { security.Register(helpBinary{}) }

// ── Subcommand implementations ────────────────────────────────────────────────

func helpWelcome(w interface{ Write([]byte) (int, error) }) error {
	fmt.Fprintf(w, "%s — programmable security-first shell\n", bold("adssh"))
	fmt.Fprintf(w, "New here? Type %s for a short tour.\n\n", bold("help start"))

	fmt.Fprintf(w, "%s\n", header("CATEGORIES"))
	width := termWidth() - 4
	for _, c := range security.HelpCategories() {
		entries := security.HelpByCategory(c)
		var names []string
		for _, e := range entries {
			names = append(names, e.Name)
		}
		fmt.Fprintf(w, "  %s\n", boldCyan(c))
		for _, line := range wrapCommaList(names, width) {
			fmt.Fprintf(w, "    %s\n", line)
		}
	}

	fmt.Fprintf(w, "\nEvery name above is a topic: %s\n", bold("help <name>"))
	fmt.Fprintf(w, "%s prints a one-line summary of each. %s searches them.\n",
		bold("help list"), bold("help search <word>"))

	fmt.Fprintf(w, "\n%s\n", header("QUICK START"))
	examples := []struct{ cmd, desc string }{
		{"help start", "start here: a short tour of adssh"},
		{"help shell", "pipes, redirection, globs, known limits"},
		{"help editing", "line editing keys"},
		{"help starlark", "Starlark primer"},
		{"help ssh", "how login works"},
		{"help keys", "SSH login keys"},
		{"help guard", "listener bans"},
		{"help image", "read a disk image"},
		{"help pcap", "read a capture file"},
		{"help timeline", "verified audit ledger"},
		{"help watch", "file hashes and baselines"},
		{"help policy", "Rego allow and deny"},
		{"help do", "one-shot credentialed command"},
		{"help host", "signed host profile"},
		{"help list vbin", "one-line summary of every built-in command"},
		{"help search <keyword>", "search all topics"},
	}
	for _, ex := range examples {
		fmt.Fprintf(w, "  %-34s %s\n", boldWhite(ex.cmd), ex.desc)
	}

	fmt.Fprintf(w, "\nType any command followed by %s for usage.\n", bold("--help"))
	return nil
}

func helpTopic(w interface{ Write([]byte) (int, error) }, name string) error {
	entry, ok := security.GetHelp(name)
	if !ok {
		// Try search as fallback
		results := security.SearchHelp(name)
		if len(results) == 0 {
			fmt.Fprintf(w, "No help found for %q. Try: help search %s\n", name, name)
			return nil
		}
		fmt.Fprintf(w, "No exact match for %q. Did you mean one of these?\n\n", name)
		for _, r := range results {
			if len(results) > 8 {
				break
			}
			fmt.Fprintf(w, "  %-16s [%s]  %s\n", boldWhite(r.Name), boldCyan(r.Category), r.Summary)
		}
		return nil
	}

	width := termWidth()

	// Title line
	title := entry.Name
	if entry.Summary != "" {
		title += " — " + entry.Summary
	}
	fmt.Fprintf(w, "%s\n", bold(title))
	fmt.Fprintf(w, "Category: %s\n", boldCyan(entry.Category))

	if entry.Description != "" {
		fmt.Fprintf(w, "\n%s\n", header("DESCRIPTION"))
		fmt.Fprintf(w, "%s\n", wordWrap(entry.Description, width-2))
	}

	if entry.Usage != "" {
		fmt.Fprintf(w, "\n%s\n", header("USAGE"))
		for _, line := range strings.Split(entry.Usage, "\n") {
			fmt.Fprintf(w, "  %s\n", boldWhite(strings.TrimSpace(line)))
		}
	}

	if len(entry.Examples) > 0 {
		fmt.Fprintf(w, "\n%s\n", header("EXAMPLES"))
		for _, ex := range entry.Examples {
			if ex.Description != "" {
				fmt.Fprintf(w, "  %-42s %s\n", boldWhite(ex.Command), ex.Description)
			} else {
				fmt.Fprintf(w, "  %s\n", boldWhite(ex.Command))
			}
		}
	}

	if len(entry.SeeAlso) > 0 {
		fmt.Fprintf(w, "\n%s\n", header("SEE ALSO"))
		fmt.Fprintf(w, "  %s\n", strings.Join(entry.SeeAlso, ", "))
	}

	return nil
}

func helpSearch(w interface{ Write([]byte) (int, error) }, query string) error {
	results := security.SearchHelp(query)
	if len(results) == 0 {
		fmt.Fprintf(w, "No results for %q\n", query)
		return nil
	}
	fmt.Fprintf(w, "Search results for %q (%d match", query, len(results))
	if len(results) != 1 {
		fmt.Fprint(w, "es")
	}
	fmt.Fprintln(w, ")")
	fmt.Fprintln(w)
	for _, r := range results {
		name := highlightMatch(r.Name, query)
		summary := highlightMatch(r.Summary, query)
		fmt.Fprintf(w, "  %-18s [%s]  %s\n", boldWhite(name), boldCyan(r.Category), summary)
	}
	return nil
}

func helpList(w interface{ Write([]byte) (int, error) }, cat string) error {
	var entries []security.HelpEntry
	if cat == "" {
		entries = security.AllHelpEntries()
	} else {
		entries = security.HelpByCategory(cat)
		if len(entries) == 0 {
			fmt.Fprintf(w, "No entries for category %q\n", cat)
			return nil
		}
	}

	currentCat := ""
	for _, e := range entries {
		if e.Category != currentCat {
			currentCat = e.Category
			fmt.Fprintf(w, "\n%s\n", header(strings.ToUpper(currentCat)))
		}
		fmt.Fprintf(w, "  %-18s %s\n", boldWhite(e.Name), e.Summary)
	}
	return nil
}

func helpCategories(w interface{ Write([]byte) (int, error) }) error {
	fmt.Fprintln(w, "Available categories:")
	fmt.Fprintln(w)
	for _, cat := range security.HelpCategories() {
		entries := security.HelpByCategory(cat)
		fmt.Fprintf(w, "  %-12s %d topic(s)\n", boldCyan(cat), len(entries))
	}
	return nil
}

func helpExamples(w interface{ Write([]byte) (int, error) }, name string) error {
	entry, ok := security.GetHelp(name)
	if !ok {
		fmt.Fprintf(w, "No help found for %q\n", name)
		return nil
	}
	if len(entry.Examples) == 0 {
		fmt.Fprintf(w, "No examples for %q\n", name)
		return nil
	}
	fmt.Fprintf(w, "%s\n\n", bold(entry.Name+" — examples"))
	for _, ex := range entry.Examples {
		fmt.Fprintf(w, "  %s\n", boldWhite(ex.Command))
		if ex.Description != "" {
			fmt.Fprintf(w, "    %s\n", ex.Description)
		}
		fmt.Fprintln(w)
	}
	return nil
}

// ANSI styles used by help output. security keeps its own copy for audit output.
const (
	ansiReset     = "\033[0m"
	ansiBold      = "\033[1m"
	ansiBoldCyan  = "\033[1;36m"
	ansiBoldWhite = "\033[1;37m"
	ansiBoldUnder = "\033[1;4m"
)

// wordWrap wraps text at width characters, preserving existing newlines.
func wordWrap(text string, width int) string {
	if width <= 0 {
		width = 80
	}
	var sb strings.Builder
	paragraphs := strings.Split(text, "\n")
	for pi, para := range paragraphs {
		if para == "" {
			sb.WriteByte('\n')
			continue
		}
		words := strings.Fields(para)
		lineLen := 0
		for i, w := range words {
			wl := len(w)
			if lineLen == 0 {
				sb.WriteString(w)
				lineLen = wl
			} else if lineLen+1+wl > width {
				sb.WriteByte('\n')
				sb.WriteString(w)
				lineLen = wl
			} else {
				sb.WriteByte(' ')
				sb.WriteString(w)
				lineLen += 1 + wl
			}
			_ = i
		}
		if pi < len(paragraphs)-1 {
			sb.WriteByte('\n')
		}
	}
	return sb.String()
}
