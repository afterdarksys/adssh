package security

import (
	"sort"
	"strings"
)

// HelpEntry is one topic in the help system.
type HelpEntry struct {
	Name        string
	Category    string // "vbin", "builtin", "starlark", "concept", "security"
	Summary     string // one line, shown in listings
	Description string // full description, multiple paragraphs OK
	Usage       string // usage string(s)
	Examples    []HelpExample
	SeeAlso     []string
	Tags        []string // searchable keywords
}

// HelpExample is a single usage example within a HelpEntry.
type HelpExample struct {
	Command     string
	Description string
}

var helpEntries []HelpEntry

// RegisterHelp appends a help entry to the registry.
// If an entry with the same name already exists it is replaced.
func RegisterHelp(e HelpEntry) {
	for i, existing := range helpEntries {
		if strings.EqualFold(existing.Name, e.Name) {
			helpEntries[i] = e
			return
		}
	}
	helpEntries = append(helpEntries, e)
}

// AllHelpEntries returns a copy of all registered help entries.
func AllHelpEntries() []HelpEntry {
	out := make([]HelpEntry, len(helpEntries))
	copy(out, helpEntries)
	return out
}

// GetHelp returns the help entry for an exact name match (case-insensitive).
func GetHelp(name string) (*HelpEntry, bool) {
	lc := strings.ToLower(name)
	for i, e := range helpEntries {
		if strings.ToLower(e.Name) == lc {
			cp := helpEntries[i]
			return &cp, true
		}
	}
	return nil, false
}

// SearchHelp performs a ranked, case-insensitive search across Name, Summary,
// Description, Tags, and Examples. Returns deduplicated, sorted results.
//
// Ranking: name match (3 pts) > tag match (2 pts) > body match (1 pt).
func SearchHelp(query string) []HelpEntry {
	lq := strings.ToLower(query)

	type scored struct {
		entry HelpEntry
		score int
	}
	var results []scored

	for _, e := range helpEntries {
		score := 0

		if strings.Contains(strings.ToLower(e.Name), lq) {
			score += 3
		}
		for _, t := range e.Tags {
			if strings.Contains(strings.ToLower(t), lq) {
				score += 2
				break
			}
		}
		if score == 0 {
			if strings.Contains(strings.ToLower(e.Summary), lq) ||
				strings.Contains(strings.ToLower(e.Description), lq) {
				score += 1
			}
		}
		for _, ex := range e.Examples {
			if strings.Contains(strings.ToLower(ex.Command), lq) ||
				strings.Contains(strings.ToLower(ex.Description), lq) {
				if score == 0 {
					score = 1
				}
				break
			}
		}

		if score > 0 {
			results = append(results, scored{entry: e, score: score})
		}
	}

	sort.SliceStable(results, func(i, j int) bool {
		if results[i].score != results[j].score {
			return results[i].score > results[j].score
		}
		return results[i].entry.Name < results[j].entry.Name
	})

	out := make([]HelpEntry, len(results))
	for i, r := range results {
		out[i] = r.entry
	}
	return out
}

// HelpCategories returns a unique, sorted list of all categories in the registry.
func HelpCategories() []string {
	seen := map[string]bool{}
	for _, e := range helpEntries {
		seen[e.Category] = true
	}
	cats := make([]string, 0, len(seen))
	for c := range seen {
		cats = append(cats, c)
	}
	sort.Strings(cats)
	return cats
}

// HelpByCategory returns all entries whose Category matches cat (case-insensitive).
func HelpByCategory(cat string) []HelpEntry {
	lc := strings.ToLower(cat)
	var out []HelpEntry
	for _, e := range helpEntries {
		if strings.ToLower(e.Category) == lc {
			out = append(out, e)
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

// PopulateVBINHelp registers a help entry for every virtual binary.
// A topic that already owns the name keeps its text. An empty usage is filled
// from the command. A topic that documents something else under the same name,
// such as the Starlark net namespace, gains a COMMAND section so the command
// is still reachable. Called on every help invocation. A second call does not
// append the COMMAND section again.
func PopulateVBINHelp() {
	for _, vb := range ListVBins() {
		usage := strings.TrimSpace(vb.Usage())
		existing, exists := GetHelp(vb.Name())
		if !exists {
			RegisterHelp(HelpEntry{
				Name:     vb.Name(),
				Category: "vbin",
				Summary:  vb.Description(),
				Usage:    usage,
				Tags:     []string{vb.Name(), "vbin"},
			})
			continue
		}
		changed := false
		if strings.TrimSpace(existing.Usage) == "" && usage != "" {
			existing.Usage = usage
			changed = true
		}
		if usage != "" && !commandTopicCovers(existing, vb.Name(), usage) {
			existing.Description = strings.TrimRight(existing.Description, "\n") +
				"\n\nCOMMAND\n" + vb.Description() + "\n\n" + usage
			changed = true
		}
		if changed {
			RegisterHelp(*existing)
		}
	}
}

// commandTopicCovers reports whether a topic already documents this command.
// A usage that is the command ("do --user ...") counts. A usage that is a
// namespace ("net.<method>") does not.
func commandTopicCovers(e *HelpEntry, name, usage string) bool {
	if strings.Contains(e.Description, usage) || strings.Contains(e.Usage, usage) {
		return true
	}
	u := strings.TrimSpace(e.Usage)
	return u == name || strings.HasPrefix(u, name+" ") || strings.HasPrefix(u, name+"\n")
}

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
