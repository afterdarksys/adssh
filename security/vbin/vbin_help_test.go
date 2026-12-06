package vbin

import (
	"bytes"
	"regexp"
	"strings"
	"testing"

	"github.com/afterdarksys/adssh/security"
)

var ansiSeq = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// TestHelpWelcomeTopicsResolve checks that every "help <topic>" the welcome
// screen suggests opens a real topic, and that help start comes first.
func TestHelpWelcomeTopicsResolve(t *testing.T) {
	security.PopulateVBINHelp()
	var buf bytes.Buffer
	if err := helpWelcome(&buf); err != nil {
		t.Fatalf("helpWelcome: %v", err)
	}
	text := ansiSeq.ReplaceAllString(buf.String(), "")
	first := strings.Index(text, "help ")
	if first < 0 || !strings.HasPrefix(text[first:], "help start") {
		t.Fatalf("welcome does not mention help start first:\n%s", text)
	}
	topic := regexp.MustCompile(`(?:^|\s)help ([a-z0-9-]+)`)
	subcommands := map[string]bool{"list": true, "search": true, "categories": true, "examples": true}
	seen := 0
	for _, m := range topic.FindAllStringSubmatch(text, -1) {
		if subcommands[m[1]] {
			continue
		}
		seen++
		if _, ok := security.GetHelp(m[1]); !ok {
			t.Errorf("welcome suggests help %s, which has no topic", m[1])
		}
	}
	if seen == 0 {
		t.Fatal("welcome suggests no topics")
	}
}

// TestHelpWelcomeListsEveryTopic checks the index names every topic and does
// not hide the rest behind an ellipsis.
func TestHelpWelcomeListsEveryTopic(t *testing.T) {
	security.PopulateVBINHelp()
	var buf bytes.Buffer
	if err := helpWelcome(&buf); err != nil {
		t.Fatalf("helpWelcome: %v", err)
	}
	text := ansiSeq.ReplaceAllString(buf.String(), "")
	if strings.Contains(text, "...") {
		t.Fatalf("welcome truncates topic names:\n%s", text)
	}
	seen := map[string]bool{}
	for _, field := range strings.Fields(text) {
		seen[strings.Trim(field, ",")] = true
	}
	for _, e := range security.AllHelpEntries() {
		if !seen[e.Name] {
			t.Errorf("welcome omits topic %s", e.Name)
		}
	}
}
