// Threats: this command reads the audit ledger and the in-memory jail.
// The ledger is verified one HMAC at a time and nothing is printed when a
// link fails, the file is a symlink, or the file is larger than 32 MiB.
// The audit line for the read is the path and the event count. Packet
// payloads and file bytes are not in the ledger. Not covered: a ledger
// whose HMAC key is not the one this process loaded.
package vbin

import (
	"context"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/afterdarksys/adssh/internal/guard"
	"github.com/afterdarksys/adssh/security"
)

func init() { security.Register(timelineBinary{}) }

type timelineBinary struct{}

func (timelineBinary) Name() string { return "timeline" }

func (timelineBinary) Description() string {
	return "Print the verified audit ledger and current listener bans"
}

func (timelineBinary) Usage() string {
	return `timeline [--ledger PATH]

Print the hash-chained audit ledger in time order, then the listener bans
this process is holding. A ledger that does not verify prints nothing.
PATH defaults to the ledger this process is writing.`
}

const timelineMaxBytes int64 = 32 << 20

var timelineAudit = func(ctx context.Context, event string) error {
	return security.EngineOrDefault(ctx).LogEvent(event)
}

func (timelineBinary) Run(ctx context.Context, args []string) error {
	ledger := ""
	for i := 1; i < len(args); i++ {
		if args[i] != "--ledger" || i+1 >= len(args) || ledger != "" {
			return fmt.Errorf("timeline: usage: %s", timelineBinary{}.Usage())
		}
		i++
		ledger = args[i]
	}
	eng := security.EngineOrDefault(ctx)
	if ledger == "" {
		path, ok := eng.ChainPath()
		if !ok {
			return fmt.Errorf("timeline: audit chain is not configured")
		}
		ledger = path
	}
	entries, err := eng.ReadLedgerEntries(ledger, timelineMaxBytes)
	if err != nil {
		return fmt.Errorf("timeline: %w", err)
	}
	if err := timelineAudit(ctx, fmt.Sprintf("TIMELINE_READ path=%s events=%d", ledger, len(entries))); err != nil {
		return fmt.Errorf("timeline: audit: %w", err)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "ledger=%s events=%d verified=true\n", ledger, len(entries))
	shown := entries
	if len(shown) > 256 {
		shown = shown[len(shown)-256:]
		fmt.Fprintf(&b, "shown=%d\n", len(shown))
	}
	for _, entry := range shown {
		text := entry.Command
		if text == "" {
			text = entry.Type
		}
		fmt.Fprintf(&b, "%s %s user=%s %s\n", entry.Timestamp, entry.Type, entry.User, timelineLine(text))
	}
	st := guard.Status()
	if st.Note == guard.NotConfiguredNote {
		b.WriteString("bans=unconfigured\n")
	} else {
		fmt.Fprintf(&b, "bans=%d\n", len(st.Bans))
		for _, ban := range st.Bans {
			fmt.Fprintf(&b, "ban addr=%s until=%s reason=%s\n", ban.Addr, ban.Until.UTC().Format(time.RFC3339), timelineLine(ban.Reason))
		}
	}
	_, err = io.WriteString(commandStdout(ctx), b.String())
	return err
}

func timelineLine(s string) string {
	s = strings.ReplaceAll(s, "\n", " ")
	s = strings.ReplaceAll(s, "\r", " ")
	if len(s) > 512 {
		s = s[:512]
	}
	return s
}
