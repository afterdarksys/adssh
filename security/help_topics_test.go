package security

import (
	"regexp"
	"strings"
	"testing"
)

var ansiSeq = regexp.MustCompile(`\x1b\[[0-9;]*m`)

// TestHelpSeeAlsoResolve checks every SEE ALSO name points at a real topic.
func TestHelpSeeAlsoResolve(t *testing.T) {
	PopulateVBINHelp()
	for _, e := range AllHelpEntries() {
		for _, name := range e.SeeAlso {
			if _, ok := GetHelp(name); !ok {
				t.Errorf("help %s: SEE ALSO %q has no topic", e.Name, name)
			}
		}
	}
}

// TestHelpNewTopicsExist checks the tour and reference topics are registered.
func TestHelpNewTopicsExist(t *testing.T) {
	PopulateVBINHelp()
	for _, name := range []string{
		"start", "shell", "editing", "keys", "ssh", "adssh-starlark", "starlark",
		"fs", "str", "az", "log", "expect", "i18n", "cloud",
		"image", "pcap", "timeline", "watch", "do", "host",
	} {
		e, ok := GetHelp(name)
		if !ok {
			t.Errorf("help %s is missing", name)
			continue
		}
		if e.Summary == "" || e.Description == "" {
			t.Errorf("help %s has no summary or description", name)
		}
	}
	keys, ok := GetHelp("keys")
	if ok {
		body := keys.Summary + "\n" + keys.Description
		if !strings.Contains(body, "authorized_keys") && !strings.Contains(body, "Ed25519") {
			t.Error("help keys does not describe SSH login keys")
		}
	}
	if editing, ok := GetHelp("editing"); ok && !strings.Contains(editing.Description, "emacs") {
		t.Error("help editing does not describe line editing")
	}
	if plugins, ok := GetHelp("plugins"); ok && strings.Contains(plugins.Description, "Name()") {
		t.Error("help plugins claims AdsshPlugin.Name()")
	}
}

// TestHelpCoversEveryVBin checks each registered command has a topic that
// documents its usage, and that a second refresh does not duplicate it.
func TestHelpCoversEveryVBin(t *testing.T) {
	PopulateVBINHelp()
	PopulateVBINHelp()
	byName := map[string]HelpEntry{}
	for _, e := range AllHelpEntries() {
		byName[e.Name] = e
	}
	for _, vb := range ListVBins() {
		e, ok := byName[vb.Name()]
		if !ok {
			t.Errorf("no help topic for command %s", vb.Name())
			continue
		}
		usage := strings.TrimSpace(vb.Usage())
		body := e.Usage + "\n" + e.Description
		if usage != "" && !strings.Contains(body, usage) && !commandTopicCovers(&e, vb.Name(), usage) {
			t.Errorf("help %s does not document the command usage", vb.Name())
		}
		if strings.Count(e.Description, "\nCOMMAND\n") > 1 {
			t.Errorf("help %s documents the command twice", vb.Name())
		}
	}
}

// TestHelpTextAvoidsKnownFalseClaims guards corrections to help text that
// once described behavior adssh does not have.
func TestHelpTextAvoidsKnownFalseClaims(t *testing.T) {
	for _, e := range AllHelpEntries() {
		for _, ex := range e.Examples {
			for _, fn := range []string{"exec_cmd([", "exec_async([", "exec_json(["} {
				if strings.Contains(ex.Command, fn) {
					t.Errorf("help %s example passes a list to %s: %s", e.Name, strings.TrimSuffix(fn, "(["), ex.Command)
				}
			}
			if strings.Contains(ex.Command, "export PROMPT") {
				t.Errorf("help %s: PROMPT is a Starlark variable, not exported: %s", e.Name, ex.Command)
			}
		}
	}
}
