package security

import (
	"bytes"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogSourceIsReadOnly(t *testing.T) {
	src, err := os.ReadFile("vbin_log.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, banned := range []string{"O_WRONLY", "O_RDWR", "O_APPEND", "os.Create", "WriteFile", "time.Now"} {
		if bytes.Contains(src, []byte(banned)) {
			t.Fatalf("log source contains %s", banned)
		}
	}
}

func TestLogReadsSSHDAndSudo(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	body := strings.Join([]string{
		"Mar  3 12:34:56 host sshd[1234]: Failed password for root from 1.2.3.4 port 22 ssh2",
		"Mar  3 12:34:57 host sshd[1234]: Failed password for invalid user admin from 1.2.3.4 port 22 ssh2",
		"Mar  3 12:34:58 host sshd[1234]: Accepted publickey for alice from 10.0.0.8 port 22 ssh2: ED25519 SHA256:abc",
		"Mar  3 12:34:59 host sshd[1234]: Received disconnect from 10.0.0.8 port 22:11: Bye",
		"Mar  3 12:35:00 host sshd[1234]: Disconnected from user alice 10.0.0.8 port 22",
		"Mar  3 12:35:01 host sudo:    alice : TTY=pts/0 ; PWD=/home/alice ; USER=root ; COMMAND=/bin/ls -la /tmp",
		"Mar  3 12:35:02 host CRON[9]: (root) CMD (true)",
		"not a syslog line",
		`<34>1 2026-03-03T12:35:03.003Z host sshd 99 ID47 [meta@1 i="1"] Failed password for bob from 192.0.2.10 port 22 ssh2`,
		"2026-03-03T12:35:04Z host sshd-session[50]: Accepted password for carol from 2001:db8::1 port 22 ssh2",
		"",
	}, "\n")
	before := []byte(body)
	if err := os.WriteFile(path, before, 0600); err != nil {
		t.Fatal(err)
	}
	var audit string
	prev := observeAudit
	observeAudit = func(event string) error {
		audit = event
		return nil
	}
	t.Cleanup(func() { observeAudit = prev })

	var stdout bytes.Buffer
	if err := (logBinary{}).Run(keysCtx(t, &stdout), []string{"log", "sshd", path}); err != nil {
		t.Fatal(err)
	}
	events := decodeLogEvents(t, stdout.String())
	if len(events) != 7 {
		t.Fatalf("events=%d audit=%s stdout=%s", len(events), audit, stdout.String())
	}
	want := []logEvent{
		{Event: "failed", User: "root", From: "1.2.3.4", Method: "password", Program: "sshd"},
		{Event: "invalid", User: "admin", From: "1.2.3.4", Method: "password", Program: "sshd"},
		{Event: "accepted", User: "alice", From: "10.0.0.8", Method: "publickey", Program: "sshd"},
		{Event: "disconnect", From: "10.0.0.8", Program: "sshd"},
		{Event: "disconnect", User: "alice", From: "10.0.0.8", Program: "sshd"},
		{TS: "2026-03-03T12:35:03.003Z", Event: "failed", User: "bob", From: "192.0.2.10", Method: "password", Program: "sshd"},
		{TS: "2026-03-03T12:35:04Z", Event: "accepted", User: "carol", From: "2001:db8::1", Method: "password", Program: "sshd-session"},
	}
	for i, ev := range want {
		got := events[i]
		if got.TS != ev.TS || got.Event != ev.Event || got.User != ev.User || got.From != ev.From || got.Method != ev.Method || got.Program != ev.Program {
			t.Fatalf("event %d got %+v want %+v", i, got, ev)
		}
		if i < 5 && got.TS != "" {
			t.Fatalf("event %d invented a year: %+v", i, got)
		}
	}
	if strings.Contains(stdout.String(), "COMMAND=") || strings.Contains(stdout.String(), "CRON") {
		t.Fatalf("sshd parser kept other programs: %s", stdout.String())
	}
	if strings.Contains(audit, "alice") || strings.Contains(audit, "Failed") || strings.Contains(audit, "1.2.3.4") {
		t.Fatalf("audit carried log text: %s", audit)
	}
	if !strings.Contains(audit, `parser=sshd`) || !strings.Contains(audit, "records=7") || !strings.Contains(audit, "keys=0") {
		t.Fatalf("audit: %s", audit)
	}
	after, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(before, after) {
		t.Fatal("log rewrote the file")
	}

	stdout.Reset()
	if err := (logBinary{}).Run(keysCtx(t, &stdout), []string{"log", "sudo", path}); err != nil {
		t.Fatal(err)
	}
	sudoEvents := decodeLogEvents(t, stdout.String())
	if len(sudoEvents) != 1 || sudoEvents[0].Event != "sudo" || sudoEvents[0].User != "alice" || sudoEvents[0].As != "root" || sudoEvents[0].Command != "/bin/ls -la /tmp" {
		t.Fatalf("sudo: %+v", sudoEvents)
	}

	stdout.Reset()
	if err := (logBinary{}).Run(keysCtx(t, &stdout), []string{"log", "sshd", path, "where", "event=failed"}); err != nil {
		t.Fatal(err)
	}
	failed := decodeLogEvents(t, stdout.String())
	if len(failed) != 2 || failed[0].User != "root" || failed[1].User != "bob" {
		t.Fatalf("where: %+v", failed)
	}

	stdout.Reset()
	if err := (logBinary{}).Run(keysCtx(t, &stdout), []string{"log", "sshd", path, "count", "from"}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(stdout.String(), "Failed password") || strings.Contains(stdout.String(), "alice") {
		t.Fatalf("count printed log text: %s", stdout.String())
	}
	counts := decodeLogCounts(t, stdout.String())
	if len(counts) != 4 || counts[0].Value != "10.0.0.8" || counts[0].Count != 3 || counts[1].Value != "1.2.3.4" || counts[1].Count != 2 {
		t.Fatalf("counts: %+v", counts)
	}
}

func TestLogMessageParsersRejectTamperedLines(t *testing.T) {
	cases := []struct {
		line  string
		event string
		user  string
		from  string
	}{
		{`Mar  3 12:34:56 host sshd[1]: Failed password for root from 1.2.3.999 port 22 ssh2`, "unparsed", "", ""},
		{`<192>Mar  3 12:34:56 host sshd[1]: Accepted password for root from 1.2.3.4 port 22 ssh2`, "unparsed", "", ""},
		{`<34>1 2026-03-03T12:35:03Z host sshd 1 ID47 [unterminated Failed password for root from 1.2.3.4 port 22 ssh2`, "unparsed", "", ""},
		{`<34>1 2026-03-03T12:35:03Z host sshd 1 ID47 [id k="a\]b"] Failed password for root from 1.2.3.4 port 22 ssh2`, "failed", "root", "1.2.3.4"},
		{`Mar  3 12:34:56 host sshd[1]: Failed keyboard-interactive for sam from 127.0.0.1 port 22 ssh2`, "failed", "sam", "127.0.0.1"},
		{`Mar  3 12:34:56 host sshd[1]: Connection closed by invalid user sam 127.0.0.1 port 22 [preauth]`, "invalid", "sam", "127.0.0.1"},
		{`Mar  3 12:34:56 host sudo: alice : TTY=pts/0 ; PWD=/tmp ; USER=root ; COMMAND=ls`, "unparsed", "", ""},
	}
	for _, tc := range cases {
		ev := parseSyslog(tc.line)
		applyLogMessage(&ev)
		if ev.Event != tc.event || ev.User != tc.user || ev.From != tc.from {
			t.Fatalf("line %q got event=%s user=%s from=%s", tc.line, ev.Event, ev.User, ev.From)
		}
		if strings.Contains(tc.line, "Mar  3") && ev.TS != "" {
			t.Fatalf("invented ts %q for %q", ev.TS, tc.line)
		}
	}
	long := "Mar  3 12:34:56 host sshd[1]: " + strings.Repeat("A", 600) + "TAILMARKER"
	ev := parseSyslog(long)
	if len(ev.Message) > logMaxMessage || strings.Contains(ev.Message, "TAILMARKER") {
		t.Fatalf("message was not capped: %d", len(ev.Message))
	}
}

func TestLogRefusesUnsafeFilesAndPrintsNothing(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	line := []byte("Mar  3 12:34:56 host sshd[1]: Accepted password for root from 1.2.3.4 port 22 ssh2\n")
	if err := os.WriteFile(path, line, 0600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(path, link); err != nil {
		t.Fatal(err)
	}
	huge := filepath.Join(dir, "huge")
	f, err := os.Create(huge)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.Truncate(investigationMaxFile + 1); err != nil {
		t.Fatal(err)
	}
	f.Close()
	long := filepath.Join(dir, "long")
	if err := os.WriteFile(long, bytes.Repeat([]byte("x"), (1<<20)+2), 0600); err != nil {
		t.Fatal(err)
	}

	var stdout bytes.Buffer
	ctx := keysCtx(t, &stdout)
	for _, args := range [][]string{
		{"log", "sshd", link},
		{"log", "sshd", "/dev/null"},
		{"log", "sshd", dir},
		{"log", "sshd", huge},
		{"log", "sshd", long},
		{"log", "sshd", "missing.log"},
		{"log", "dns", path},
		{"log", "sshd"},
		{"log", "sshd", path, "where", "nope=1"},
		{"log", "sshd", path, "count", "nope"},
		{"log", "sshd", "-"},
		{"log", "sshd", "bad\nname"},
	} {
		stdout.Reset()
		if err := (logBinary{}).Run(ctx, args); err == nil || stdout.Len() != 0 {
			t.Fatalf("%v err=%v stdout=%q", args, err, stdout.String())
		}
	}

	prev := observeAudit
	observeAudit = func(string) error { return io.ErrClosedPipe }
	t.Cleanup(func() { observeAudit = prev })
	stdout.Reset()
	err = (logBinary{}).Run(ctx, []string{"log", "sshd", path})
	if err == nil || stdout.Len() != 0 {
		t.Fatalf("audit failure err=%v stdout=%q", err, stdout.String())
	}
}

func TestLogCountCapsKeysAndEvents(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "auth.log")
	body := strings.Join([]string{
		"Mar  3 12:34:56 host sshd[1]: Failed password for root from 1.2.3.4 port 22 ssh2",
		"Mar  3 12:34:57 host sshd[1]: Failed password for root from 10.0.0.8 port 22 ssh2",
		"",
	}, "\n")
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	prevEvents, prevKeys := logMaxEvents, logMaxKeys
	t.Cleanup(func() {
		logMaxEvents = prevEvents
		logMaxKeys = prevKeys
	})

	logMaxEvents = 1
	logMaxKeys = prevKeys
	var stdout bytes.Buffer
	if err := (logBinary{}).Run(keysCtx(t, &stdout), []string{"log", "sshd", path, "count", "from"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), `"value":"1.2.3.4"`) || strings.Contains(stdout.String(), "10.0.0.8") || !strings.Contains(stdout.String(), `"truncated":true`) {
		t.Fatalf("event cap stdout: %s", stdout.String())
	}

	logMaxEvents = prevEvents
	logMaxKeys = 1
	stdout.Reset()
	if err := (logBinary{}).Run(keysCtx(t, &stdout), []string{"log", "sshd", path, "count", "from"}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(stdout.String(), `"truncated":true`) || strings.Count(stdout.String(), `"field"`) != 1 {
		t.Fatalf("key cap stdout: %s", stdout.String())
	}
}

func TestLogEmptyFileAuditsZero(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "empty")
	if err := os.WriteFile(path, nil, 0600); err != nil {
		t.Fatal(err)
	}
	var audit string
	prev := observeAudit
	observeAudit = func(event string) error {
		audit = event
		return nil
	}
	t.Cleanup(func() { observeAudit = prev })
	var stdout bytes.Buffer
	if err := (logBinary{}).Run(keysCtx(t, &stdout), []string{"log", path}); err != nil {
		t.Fatal(err)
	}
	if stdout.Len() != 0 || !strings.Contains(audit, "records=0") || !strings.Contains(audit, "parser=syslog") {
		t.Fatalf("audit=%s stdout=%q", audit, stdout.String())
	}
}

func decodeLogEvents(t *testing.T, text string) []logEvent {
	t.Helper()
	var out []logEvent
	dec := json.NewDecoder(strings.NewReader(text))
	for dec.More() {
		var ev logEvent
		if err := dec.Decode(&ev); err != nil {
			t.Fatal(err)
		}
		out = append(out, ev)
	}
	return out
}

func decodeLogCounts(t *testing.T, text string) []logCountLine {
	t.Helper()
	var out []logCountLine
	dec := json.NewDecoder(strings.NewReader(text))
	for dec.More() {
		var row logCountLine
		if err := dec.Decode(&row); err != nil {
			t.Fatal(err)
		}
		if row.Field == "" {
			continue
		}
		out = append(out, row)
	}
	return out
}
