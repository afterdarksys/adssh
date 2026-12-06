// Threats: log reads one regular text file and prints JSON events or
// field counts. The open is read-only and refuses a symlink, a device,
// a directory, a pipe, a socket, an empty path, a NUL, and a file over
// 64 MiB. A line over 1 MiB refuses the file before any output. The
// parsers are fixed; a caller cannot supply a regular expression. A
// stamp with no year stays blank. Message text is capped. The audit
// line is the path, the parser, and the counts. It does not carry the
// lines, the users, or the addresses. An audit failure prints nothing.
// Not covered: DNS query logs, auditd, and binary wtmp.
package vbin

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/afterdarksys/adssh/security"
)

func init() { security.Register(logBinary{}) }

type logBinary struct{}

func (logBinary) Name() string { return "log" }

func (logBinary) Description() string {
	return "Read sshd and sudo fields from a text log"
}

func (logBinary) Usage() string {
	return "log [syslog|sshd|sudo] FILE [where FIELD=VALUE] [count FIELD]"
}

const (
	logMaxMessage = 512
	logMaxUser    = 64
	logMaxWhere   = 256
)

var (
	logMaxEvents = 10000
	logMaxKeys   = 256
)

var logMonths = map[string]struct{}{
	"Jan": {}, "Feb": {}, "Mar": {}, "Apr": {}, "May": {}, "Jun": {},
	"Jul": {}, "Aug": {}, "Sep": {}, "Oct": {}, "Nov": {}, "Dec": {},
}

type logEvent struct {
	TS      string `json:"ts"`
	Host    string `json:"host,omitempty"`
	Program string `json:"program,omitempty"`
	PID     string `json:"pid,omitempty"`
	Event   string `json:"event"`
	User    string `json:"user,omitempty"`
	From    string `json:"from,omitempty"`
	Method  string `json:"method,omitempty"`
	As      string `json:"as,omitempty"`
	Command string `json:"command,omitempty"`
	Message string `json:"message,omitempty"`
}

type logCountLine struct {
	Field string `json:"field"`
	Value string `json:"value"`
	Count int    `json:"count"`
}

type logTruncated struct {
	Truncated bool `json:"truncated"`
}

func (logBinary) Run(ctx context.Context, args []string) error {
	parser, path, whereField, whereValue, countField, err := parseLogArgs(args)
	if err != nil {
		return err
	}
	if err := refuseLogPath(path); err != nil {
		return err
	}
	full := investigationPath(ctx, path)
	f, err := openInvestigationFile(ctx, full)
	if err != nil {
		return fmt.Errorf("log: %w", err)
	}
	defer f.Close()
	events, truncated, err := readLogEvents(ctx, f, parser, whereField, whereValue)
	if err != nil {
		return err
	}
	body, keys, omitted := formatLog(events, countField, truncated)
	audit := fmt.Sprintf("LOG_READ path=%q parser=%s records=%d keys=%d omitted=%d truncated=%t", full, parser, len(events), keys, omitted, truncated)
	return emitObserved(ctx, audit, body)
}

func parseLogArgs(args []string) (parser, path, whereField, whereValue, countField string, err error) {
	usage := fmt.Errorf("log: usage: %s", logBinary{}.Usage())
	if len(args) < 2 || args[0] != "log" {
		return "", "", "", "", "", usage
	}
	i := 1
	parser = "syslog"
	switch args[i] {
	case "syslog", "sshd", "sudo":
		parser = args[i]
		i++
	}
	if i >= len(args) {
		return "", "", "", "", "", usage
	}
	path = args[i]
	i++
	for i < len(args) {
		switch args[i] {
		case "where":
			if whereField != "" || i+1 >= len(args) {
				return "", "", "", "", "", usage
			}
			field, value, ok := splitLogWhere(args[i+1])
			if !ok {
				return "", "", "", "", "", usage
			}
			whereField, whereValue = field, value
			i += 2
		case "count":
			if countField != "" || i+1 >= len(args) || !knownLogField(args[i+1]) {
				return "", "", "", "", "", usage
			}
			countField = args[i+1]
			i += 2
		default:
			return "", "", "", "", "", usage
		}
	}
	return parser, path, whereField, whereValue, countField, nil
}

func splitLogWhere(spec string) (field, value string, ok bool) {
	field, value, ok = strings.Cut(spec, "=")
	if !ok || !knownLogField(field) || value == "" || len(value) > logMaxWhere {
		return "", "", false
	}
	if strings.ContainsRune(value, 0) || strings.ContainsAny(value, "\r\n") {
		return "", "", false
	}
	return field, value, true
}

func knownLogField(name string) bool {
	switch name {
	case "ts", "host", "program", "pid", "event", "user", "from", "method", "as", "command", "message":
		return true
	default:
		return false
	}
}

func refuseLogPath(path string) error {
	if path == "" || len(path) > 4096 || strings.HasPrefix(path, "-") || strings.ContainsRune(path, 0) || strings.ContainsAny(path, "\r\n") {
		return fmt.Errorf("log: refusing path")
	}
	return nil
}

func readLogEvents(ctx context.Context, f io.Reader, parser, whereField, whereValue string) ([]logEvent, bool, error) {
	limited := &io.LimitedReader{R: f, N: investigationMaxFile + 1}
	scanner := bufio.NewScanner(limited)
	scanner.Buffer(make([]byte, 4096), (1<<20)+1)
	var events []logEvent
	truncated := false
	for scanner.Scan() {
		if err := ctx.Err(); err != nil {
			return nil, false, err
		}
		if limited.N == 0 {
			return nil, false, fmt.Errorf("log: file exceeds 64 MiB")
		}
		ev := parseSyslog(scanner.Text())
		applyLogMessage(&ev)
		if !wantLogProgram(parser, ev.Program) {
			continue
		}
		if whereField != "" && logField(ev, whereField) != whereValue {
			continue
		}
		if len(events) >= logMaxEvents {
			truncated = true
			break
		}
		events = append(events, ev)
	}
	if err := scanner.Err(); err != nil {
		return nil, false, fmt.Errorf("log: line exceeds 1 MiB")
	}
	if limited.N == 0 {
		return nil, false, fmt.Errorf("log: file exceeds 64 MiB")
	}
	return events, truncated, nil
}

func wantLogProgram(parser, program string) bool {
	switch parser {
	case "syslog":
		return true
	case "sshd":
		return program == "sshd" || program == "sshd-session"
	case "sudo":
		return program == "sudo"
	default:
		return false
	}
}

func formatLog(events []logEvent, countField string, truncated bool) (string, int, int) {
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if countField == "" {
		for _, ev := range events {
			_ = enc.Encode(ev)
		}
		if truncated {
			_ = enc.Encode(logTruncated{Truncated: true})
		}
		return buf.String(), 0, 0
	}
	counts := map[string]int{}
	omitted := 0
	for _, ev := range events {
		value := logField(ev, countField)
		if value == "" {
			continue
		}
		if _, ok := counts[value]; ok {
			counts[value]++
			continue
		}
		if len(counts) >= logMaxKeys {
			omitted++
			continue
		}
		counts[value] = 1
	}
	keys := make([]string, 0, len(counts))
	for key := range counts {
		keys = append(keys, key)
	}
	sort.Slice(keys, func(i, j int) bool {
		if counts[keys[i]] != counts[keys[j]] {
			return counts[keys[i]] > counts[keys[j]]
		}
		return keys[i] < keys[j]
	})
	for _, key := range keys {
		_ = enc.Encode(logCountLine{Field: countField, Value: key, Count: counts[key]})
	}
	if truncated || omitted > 0 {
		_ = enc.Encode(logTruncated{Truncated: true})
	}
	return buf.String(), len(keys), omitted
}

func logField(ev logEvent, name string) string {
	switch name {
	case "ts":
		return ev.TS
	case "host":
		return ev.Host
	case "program":
		return ev.Program
	case "pid":
		return ev.PID
	case "event":
		return ev.Event
	case "user":
		return ev.User
	case "from":
		return ev.From
	case "method":
		return ev.Method
	case "as":
		return ev.As
	case "command":
		return ev.Command
	case "message":
		return ev.Message
	default:
		return ""
	}
}

func parseSyslog(line string) logEvent {
	if rest, ok := stripLogPRI(line); ok {
		if ev, ok := parseLogRest(rest); ok {
			return ev
		}
	}
	if ev, ok := parseLogRest(line); ok {
		return ev
	}
	return logEvent{Event: "unparsed", Message: capLogMessage(line)}
}

func stripLogPRI(s string) (string, bool) {
	if len(s) < 3 || s[0] != '<' {
		return "", false
	}
	i := 1
	for i < len(s) && i <= 3 && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i == 1 || i >= len(s) || s[i] != '>' {
		return "", false
	}
	n, err := strconv.Atoi(s[1:i])
	if err != nil || n > 191 {
		return "", false
	}
	return s[i+1:], true
}

func parseLogRest(s string) (logEvent, bool) {
	if ev, ok := parseRFC5424(s); ok {
		return ev, true
	}
	if ev, ok := parseBSD(s); ok {
		return ev, true
	}
	if ev, ok := parseISOLog(s); ok {
		return ev, true
	}
	return logEvent{}, false
}

func parseRFC5424(s string) (logEvent, bool) {
	if !strings.HasPrefix(s, "1 ") {
		return logEvent{}, false
	}
	ts, rest, ok := takeLogToken(s[2:])
	if !ok {
		return logEvent{}, false
	}
	host, rest, ok := takeLogToken(rest)
	if !ok {
		return logEvent{}, false
	}
	app, rest, ok := takeLogToken(rest)
	if !ok {
		return logEvent{}, false
	}
	proc, rest, ok := takeLogToken(rest)
	if !ok {
		return logEvent{}, false
	}
	_, rest, ok = takeLogToken(rest)
	if !ok {
		return logEvent{}, false
	}
	msg, ok := skipLogStructured(rest)
	if !ok {
		return logEvent{}, false
	}
	ev := logEvent{Event: "unparsed", Message: capLogMessage(msg)}
	if ts != "-" {
		if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
			return logEvent{}, false
		}
		ev.TS = ts
	}
	if host != "-" && logHostOK(host) {
		ev.Host = host
	}
	if app != "-" && logProgramOK(app) {
		ev.Program = app
	}
	if proc != "-" && logPIDOK(proc) {
		ev.PID = proc
	}
	return ev, true
}

func parseBSD(s string) (logEvent, bool) {
	if len(s) < 16 || !logMonth(s[:3]) || s[3] != ' ' {
		return logEvent{}, false
	}
	rest := trimLogSpaces(s[4:])
	j := 0
	for j < len(rest) && rest[j] >= '0' && rest[j] <= '9' {
		j++
	}
	if j < 1 || j > 2 || j >= len(rest) || rest[j] != ' ' {
		return logEvent{}, false
	}
	day, err := strconv.Atoi(rest[:j])
	if err != nil || day < 1 || day > 31 {
		return logEvent{}, false
	}
	rest = rest[j+1:]
	if len(rest) < 9 || rest[8] != ' ' || !logClockOK(rest[:8]) {
		return logEvent{}, false
	}
	host, program, pid, msg, ok := takeLogTag(rest[9:])
	if !ok {
		return logEvent{}, false
	}
	return logEvent{Event: "unparsed", Host: host, Program: program, PID: pid, Message: capLogMessage(msg)}, true
}

func parseISOLog(s string) (logEvent, bool) {
	ts, rest, ok := takeLogToken(s)
	if !ok {
		return logEvent{}, false
	}
	if _, err := time.Parse(time.RFC3339Nano, ts); err != nil {
		return logEvent{}, false
	}
	host, program, pid, msg, ok := takeLogTag(rest)
	if !ok {
		return logEvent{}, false
	}
	return logEvent{TS: ts, Event: "unparsed", Host: host, Program: program, PID: pid, Message: capLogMessage(msg)}, true
}

func takeLogToken(s string) (string, string, bool) {
	if s == "" || s[0] == ' ' {
		return "", "", false
	}
	i := strings.IndexByte(s, ' ')
	if i < 0 {
		return s, "", true
	}
	if i == 0 {
		return "", "", false
	}
	return s[:i], s[i+1:], true
}

func takeLogTag(s string) (host, program, pid, msg string, ok bool) {
	host, rest, ok := takeLogToken(s)
	if !ok || !logHostOK(host) {
		return "", "", "", "", false
	}
	i := 0
	for i < len(rest) && rest[i] != '[' && rest[i] != ':' && rest[i] != ' ' {
		i++
	}
	program = rest[:i]
	if !logProgramOK(program) {
		return "", "", "", "", false
	}
	rest = rest[i:]
	if strings.HasPrefix(rest, "[") {
		end := strings.IndexByte(rest, ']')
		if end < 2 {
			return "", "", "", "", false
		}
		pid = rest[1:end]
		if !logPIDOK(pid) {
			return "", "", "", "", false
		}
		rest = rest[end+1:]
	}
	if strings.HasPrefix(rest, ":") {
		rest = rest[1:]
		if strings.HasPrefix(rest, " ") {
			rest = rest[1:]
		}
	} else if strings.HasPrefix(rest, " ") {
		rest = rest[1:]
	} else if rest != "" {
		return "", "", "", "", false
	}
	return host, program, pid, rest, true
}

func skipLogStructured(s string) (string, bool) {
	if s == "-" {
		return "", true
	}
	if strings.HasPrefix(s, "- ") {
		return s[2:], true
	}
	if !strings.HasPrefix(s, "[") {
		return "", false
	}
	for strings.HasPrefix(s, "[") {
		end := -1
		for i := 1; i < len(s); i++ {
			if s[i] == '\\' {
				if i+1 >= len(s) {
					return "", false
				}
				i++
				continue
			}
			if s[i] == ']' {
				end = i
				break
			}
		}
		if end < 0 {
			return "", false
		}
		s = s[end+1:]
	}
	if strings.HasPrefix(s, " ") {
		s = s[1:]
	}
	return s, true
}

func applyLogMessage(ev *logEvent) {
	switch ev.Program {
	case "sshd", "sshd-session":
		parseSSHD(ev)
	case "sudo":
		parseSudo(ev)
	}
}

func parseSSHD(ev *logEvent) {
	msg := ev.Message
	switch {
	case strings.HasPrefix(msg, "Failed password for invalid user "):
		fillSSHD(ev, "invalid", "password", strings.TrimPrefix(msg, "Failed password for invalid user "), true)
	case strings.HasPrefix(msg, "Failed password for "):
		fillSSHD(ev, "failed", "password", strings.TrimPrefix(msg, "Failed password for "), true)
	case strings.HasPrefix(msg, "Failed publickey for "):
		fillSSHD(ev, "failed", "publickey", strings.TrimPrefix(msg, "Failed publickey for "), true)
	case strings.HasPrefix(msg, "Failed keyboard-interactive for "):
		fillSSHD(ev, "failed", "keyboard-interactive", strings.TrimPrefix(msg, "Failed keyboard-interactive for "), true)
	case strings.HasPrefix(msg, "Accepted publickey for "):
		fillSSHD(ev, "accepted", "publickey", strings.TrimPrefix(msg, "Accepted publickey for "), true)
	case strings.HasPrefix(msg, "Accepted password for "):
		fillSSHD(ev, "accepted", "password", strings.TrimPrefix(msg, "Accepted password for "), true)
	case strings.HasPrefix(msg, "Accepted keyboard-interactive for "):
		fillSSHD(ev, "accepted", "keyboard-interactive", strings.TrimPrefix(msg, "Accepted keyboard-interactive for "), true)
	case strings.HasPrefix(msg, "Invalid user "):
		fillSSHD(ev, "invalid", "", strings.TrimPrefix(msg, "Invalid user "), true)
	case strings.HasPrefix(msg, "Received disconnect from "):
		fillSSHD(ev, "disconnect", "", strings.TrimPrefix(msg, "Received disconnect from "), false)
	case strings.HasPrefix(msg, "Disconnected from user "):
		fillSSHDUserAddr(ev, "disconnect", strings.TrimPrefix(msg, "Disconnected from user "))
	case strings.HasPrefix(msg, "Disconnected from "):
		fillSSHD(ev, "disconnect", "", strings.TrimPrefix(msg, "Disconnected from "), false)
	case strings.HasPrefix(msg, "Connection closed by authenticating user "):
		fillSSHDUserAddr(ev, "disconnect", strings.TrimPrefix(msg, "Connection closed by authenticating user "))
	case strings.HasPrefix(msg, "Connection closed by invalid user "):
		fillSSHDUserAddr(ev, "invalid", strings.TrimPrefix(msg, "Connection closed by invalid user "))
	case strings.HasPrefix(msg, "Connection closed by "):
		fillSSHD(ev, "disconnect", "", strings.TrimPrefix(msg, "Connection closed by "), false)
	}
}

func fillSSHD(ev *logEvent, event, method, rest string, withUser bool) {
	var user, from string
	var ok bool
	if withUser {
		user, from, ok = logUserFrom(rest)
	} else {
		from = addrBeforePort(rest)
		ok = ipOK(from)
	}
	if !ok {
		return
	}
	ev.Event = event
	ev.Method = method
	ev.User = user
	ev.From = from
}

func fillSSHDUserAddr(ev *logEvent, event, rest string) {
	user, from, ok := logUserThenAddr(rest)
	if !ok {
		return
	}
	ev.Event = event
	ev.User = user
	ev.From = from
}

func logUserFrom(s string) (string, string, bool) {
	const mark = " from "
	i := strings.Index(s, mark)
	if i <= 0 {
		return "", "", false
	}
	user := s[:i]
	from := addrBeforePort(s[i+len(mark):])
	if !logUserOK(user) || !ipOK(from) {
		return "", "", false
	}
	return user, from, true
}

func logUserThenAddr(s string) (string, string, bool) {
	user, rest, ok := takeLogToken(s)
	if !ok || !logUserOK(user) {
		return "", "", false
	}
	from := addrBeforePort(rest)
	if !ipOK(from) {
		return "", "", false
	}
	return user, from, true
}

func addrBeforePort(s string) string {
	const mark = " port "
	if i := strings.Index(s, mark); i > 0 {
		return s[:i]
	}
	tok, _, ok := takeLogToken(s)
	if !ok {
		return ""
	}
	return tok
}

func parseSudo(ev *logEvent) {
	msg := strings.TrimSpace(ev.Message)
	const tty = " : TTY="
	i := strings.Index(msg, tty)
	if i <= 0 {
		return
	}
	user := msg[:i]
	if !logUserOK(user) {
		return
	}
	as := sudoValue(msg[i:], "USER=")
	cmd := sudoValue(msg[i:], "COMMAND=")
	if !logUserOK(as) || !logCommandOK(cmd) {
		return
	}
	ev.Event = "sudo"
	ev.User = user
	ev.As = as
	ev.Command = capLogMessage(cmd)
}

func sudoValue(s, key string) string {
	mark := "; " + key
	i := strings.Index(s, mark)
	if i < 0 {
		return ""
	}
	v := s[i+len(mark):]
	if key != "COMMAND=" {
		if j := strings.Index(v, " ;"); j >= 0 {
			v = v[:j]
		}
	}
	return strings.TrimSpace(v)
}

func logMonth(s string) bool {
	_, ok := logMonths[s]
	return ok
}

func logClockOK(s string) bool {
	if len(s) != 8 || s[2] != ':' || s[5] != ':' {
		return false
	}
	hh, hErr := strconv.Atoi(s[0:2])
	mm, mErr := strconv.Atoi(s[3:5])
	ss, sErr := strconv.Atoi(s[6:8])
	if hErr != nil || mErr != nil || sErr != nil {
		return false
	}
	return hh >= 0 && hh <= 23 && mm >= 0 && mm <= 59 && ss >= 0 && ss <= 59
}

func logHostOK(s string) bool {
	if len(s) == 0 || len(s) > 255 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' || c == ':' {
			continue
		}
		return false
	}
	return true
}

func logProgramOK(s string) bool {
	if len(s) == 0 || len(s) > 32 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '.' || c == '_' || c == '-' {
			continue
		}
		return false
	}
	return true
}

func logPIDOK(s string) bool {
	if len(s) == 0 || len(s) > 10 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
	}
	return true
}

func logUserOK(s string) bool {
	if len(s) == 0 || len(s) > logMaxUser {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c <= ' ' || c == 0x7f || c == '=' || c == ',' {
			return false
		}
	}
	return true
}

func logCommandOK(s string) bool {
	if len(s) == 0 || len(s) > logMaxMessage || s[0] != '/' {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 0x20 || s[i] == 0x7f {
			return false
		}
	}
	return true
}

func ipOK(s string) bool {
	if len(s) == 0 || len(s) > 64 {
		return false
	}
	return net.ParseIP(s) != nil
}

func capLogMessage(s string) string {
	if len(s) <= logMaxMessage {
		return s
	}
	s = s[:logMaxMessage]
	for len(s) > 0 && !utf8.ValidString(s) {
		s = s[:len(s)-1]
	}
	return s
}

func trimLogSpaces(s string) string {
	i := 0
	for i < len(s) && s[i] == ' ' {
		i++
	}
	return s[i:]
}
