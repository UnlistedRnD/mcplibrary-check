package check

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/UnlistedRnD/mcplibrary-check/rules"
	"github.com/UnlistedRnD/mcplibrary-check/rules/program"
)

// ByTool says which tool a finding is about. It asks the failed checks again for one tool alone, and the texts of the server without its tools.
// Codes that can only be judged for the whole list are left out.
func ByTool(f *Facts, failed []Finding) map[string][]Finding {
	whole := []string{"has_tools", "tokens_total", "tool_count", "tool_name_unique", "ui_csp"}
	out := map[string][]Finding{}
	for _, e := range entries {
		rule, _ := rules.Get(e.code)
		if rule.Group != rules.Tools && rule.Group != rules.Safety || e.part != ServerPart || slices.Contains(whole, e.code) ||
			!slices.ContainsFunc(failed, func(x Finding) bool { return x.Code == e.code && x.Failed() }) {
			continue
		}
		one := *f
		one.MoreTools = false
		one.Tools = []Tool{{}}
		if x := finding(rule, e.run(&one)); x.Failed() && len(x.Seen) > 0 && strings.HasPrefix(x.Seen[0], "server: ") {
			out[e.code] = append(out[e.code], x)
		}
		one.Server.Instructions, one.Server.Description = "", ""
		for _, t := range f.Tools {
			one.Tools[0] = t
			if x := finding(rule, e.run(&one)); x.Failed() {
				x.Tool = t.label
				out[e.code] = append(out[e.code], x)
			}
		}
	}
	return out
}

// Failed says that there is something to do or to look at.
func (f Finding) Failed() bool { return f.Result == Fix || f.Result == Improve || f.Result == Look }

// EvaluateProgram runs the checks that only the command has. server is the name under which people add the server.
func EvaluateProgram(f *Facts, server string) []Finding {
	var out []Finding
	add := func(code string, seen ...string) {
		rule, _ := program.Get(code)
		out = append(out, finding(rule, fail(code, seen...)))
	}
	prefix := len("mcp__" + server + "__")
	reading := f.ToolsReason == ""
	var long, cut, both []string
	if n := utf8.RuneCountInString(f.Server.Instructions); n > 4096 {
		cut = append(cut, fmt.Sprintf("server instructions: %d characters", n))
	}
	for _, t := range f.Tools {
		if n := prefix + utf8.RuneCountInString(t.Name); n > 128 && utf8.RuneCountInString(t.Name) <= 64 {
			long = append(long, fmt.Sprintf("%s: %d characters", t.label, n))
		}
		if n := utf8.RuneCountInString(t.Description); n > 4096 {
			cut = append(cut, fmt.Sprintf("%s: %d characters", t.label, n))
		}
		if s := readsAndChanges(t); s != "" {
			both = append(both, t.label+": "+s)
		}
	}
	for _, l := range []struct {
		code string
		seen []string
	}{{"full_name_long", long}, {"text_cut", cut}, {"reads_and_changes", both}, {"tools_alike", alike(f.Tools)}} {
		if reading && l.seen != nil {
			add(l.code, l.seen...)
		}
	}
	if len(f.Tools) > 128 {
		add("too_many_for_vscode", fmt.Sprintf("%d tools", len(f.Tools)))
	}
	if f.Server.Wrong != "" {
		add("handshake", f.Server.Wrong)
	}
	if f.Server.Undeclared {
		add("tools_not_declared")
	}
	if s := f.Start; s.Done {
		if s.Ended {
			add("ends_early")
		}
		if s.Took > 30*time.Second {
			add("start_slow", fmt.Sprintf("%.0f seconds", s.Took.Seconds()))
		}
		if s.Lines > 0 {
			seen := s.Noise
			if rest := s.Lines - len(seen); rest > 0 {
				seen = append(slices.Clone(seen), fmt.Sprintf("and %d more lines", rest))
			}
			add("output_noise", seen...)
		}
		if !s.Stopped {
			add("does_not_stop")
		}
	}
	for _, x := range sameEverywhere(f) {
		add(x.code, x.seen...)
	}
	return out
}

// readsAndChanges returns the values of an input with which one tool reads and with which it changes data.
func readsAndChanges(t Tool) string {
	for _, in := range t.inputs {
		if !slices.Contains([]string{"operation", "action", "op", "mode", "command"}, in.key) {
			continue
		}
		read, change := "", ""
		for _, v := range in.Enum {
			s, _ := v.(string)
			switch _, kind := (Tool{Name: s}).verb(); kind {
			case "read":
				read = cmp.Or(read, s)
			case "change", "destroy":
				change = cmp.Or(change, s)
			}
		}
		if read != "" && change != "" {
			return in.name + " can be " + read + " and " + change
		}
	}
	return ""
}

// wordSet returns the different words of a text.
func wordSet(s string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(strings.ToLower(s)) {
		set[w] = true
	}
	return set
}

// shared says that two sets of words have at least so many of ten words in common.
func shared(a, b map[string]bool, ofTen int) bool {
	both := 0
	for w := range a {
		if b[w] {
			both++
		}
	}
	return 10*both >= ofTen*(len(a)+len(b)-both)
}

// toldApart says that the lines which only one of two texts has say something else. Many servers repeat the same long note below each description.
func toldApart(a, b map[string]bool) bool {
	only := func(a, b map[string]bool) map[string]bool {
		set := map[string]bool{}
		for line := range a {
			if !b[line] {
				maps.Copy(set, wordSet(line))
			}
		}
		return set
	}
	x, y := only(a, b), only(b, a)
	return len(x) > 0 && len(y) > 0 && !shared(x, y, 5)
}

// alike finds pairs of tools whose descriptions share nine of ten words.
func alike(tools []Tool) (seen []string) {
	const most, fewest = 300, 5 // comparing all pairs of a longer list would take too long
	sets, lines := make([]map[string]bool, 0, min(len(tools), most)), make([]map[string]bool, 0, min(len(tools), most))
	for _, t := range tools[:min(len(tools), most)] {
		text, own := start(t.Description, 2000), map[string]bool{}
		for line := range strings.SplitSeq(text, "\n") {
			own[line] = true
		}
		sets, lines = append(sets, wordSet(text)), append(lines, own)
	}
	for i, a := range sets {
		for j := i + 1; j < len(sets) && len(a) >= fewest; j++ {
			b := sets[j]
			if len(b) < fewest || tools[i].Name == tools[j].Name {
				continue
			}
			if shared(a, b, 9) && !toldApart(lines[i], lines[j]) {
				seen = append(seen, tools[i].label+" and "+tools[j].label)
			}
		}
	}
	return seen
}

type differs struct {
	code string
	seen []string
}

// sameEverywhere compares the project files with the server.
func sameEverywhere(f *Facts) (out []differs) {
	var server struct {
		Version string `json:"version"`
		Remotes []struct {
			URL string `json:"url"`
		} `json:"remotes"`
	}
	var bundle struct {
		Version   string `json:"version"`
		Generated bool   `json:"tools_generated"`
		Tools     []struct {
			Name string `json:"name"`
		} `json:"tools"`
	}
	_ = Unmarshal(f.Files.ServerJSON, &server)
	_ = Unmarshal(f.Files.Manifest, &bundle)
	versions := map[string]bool{}
	var seen []string
	for _, v := range [][2]string{{"server", f.Server.Version}, {f.Package.Name, f.Package.Version}, {"server.json", server.Version}, {"manifest.json", bundle.Version}} {
		if v[1] != "" {
			versions[strings.TrimPrefix(v[1], "v")] = true
			seen = append(seen, v[0]+": "+v[1])
		}
	}
	if len(versions) > 1 {
		out = append(out, differs{"version_differs", seen})
	}
	if u, err := url.Parse(f.Endpoint); err == nil && f.Endpoint != "" && !under(u.Hostname(), localEndings) && len(server.Remotes) > 0 {
		var named []string
		for _, r := range server.Remotes {
			named = append(named, "server.json: "+shown(r.URL))
		}
		if !slices.Contains(named, "server.json: "+shown(f.Endpoint)) {
			out = append(out, differs{"address_differs", append(named, "tested: "+shown(f.Endpoint))})
		}
	}
	if len(bundle.Tools) > 0 && !bundle.Generated && f.Server.Listed {
		var names []string
		for _, t := range bundle.Tools {
			names = append(names, t.Name)
		}
		var wrong []string
		for _, t := range f.Tools {
			if !slices.Contains(names, t.Name) {
				wrong = append(wrong, t.label+": not in the manifest")
			}
		}
		for _, n := range names {
			if !slices.ContainsFunc(f.Tools, func(t Tool) bool { return t.Name == n }) {
				wrong = append(wrong, tidy(n, maxName)+": only in the manifest")
			}
		}
		if wrong != nil {
			out = append(out, differs{"tools_differ_from_file", wrong})
		}
	}
	return out
}

// OnlyReads says that a tool reads and changes nothing, by its hints and by its name.
func (t Tool) OnlyReads() bool {
	_, kind := t.verb()
	return isTrue(t.ReadOnly) && !isTrue(t.Destructive) && kind != "destroy" && kind != "change"
}

// Label is the name of the tool, safe to show.
func (t Tool) Label() string { return cmp.Or(t.label, tidy(t.Name, maxName)) }

// SizeHelp says what makes a tool list large, with numbers from this server.
func SizeHelp(tools []Tool) (help []string) {
	texts := map[string]int{}
	starts := map[string][]string{}
	lists, inLists := 0, 0
	for _, t := range tools {
		for _, s := range t.inside {
			if len(s) >= 40 {
				texts[s]++
			}
		}
		for _, in := range t.inputs {
			if len(in.Enum) > 30 {
				b, _ := json.Marshal(in.Enum)
				lists++
				inLists += len(b)
			}
		}
		if w := words(t.Name); len(w) > 1 {
			thing := strings.TrimSuffix(w[len(w)-1], "s")
			starts[thing] = append(starts[thing], t.Label())
		}
	}
	most, wasted := "", 0
	for s, n := range texts {
		if w := (n - 1) * len(s); w > wasted || w == wasted && s < most {
			most, wasted = s, w
		}
	}
	if wasted > 2000 {
		help = append(help, fmt.Sprintf("the text \"%s\" stands there %d times, about %d tokens", tidy(most, 60), texts[most], wasted/4))
	}
	var group []string
	for _, names := range starts {
		if len(names) > len(group) || len(names) == len(group) && len(names) > 0 && names[0] < group[0] {
			group = names
		}
	}
	if len(group) >= 4 {
		help = append(help, fmt.Sprintf("%d tools could be one with an input operation: %s", len(group), strings.Join(group[:min(4, len(group))], ", ")))
	}
	if lists > 0 {
		help = append(help, fmt.Sprintf("%d long lists of allowed values, about %d tokens, could be fetched by a tool on request", lists, inLists/4))
	}
	return help
}
