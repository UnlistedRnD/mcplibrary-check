// Package report brings everything that was found into one result and writes it for people and for programs.
package report

import (
	"cmp"
	"fmt"
	"maps"
	"slices"
	"strings"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/compare"
	"github.com/UnlistedRnD/mcplibrary-check/connect"
	"github.com/UnlistedRnD/mcplibrary-check/rules"
	"github.com/UnlistedRnD/mcplibrary-check/rules/program"
	"github.com/UnlistedRnD/mcplibrary-check/run"
)

// Kind says how serious a finding is.
type Kind string

// The kinds, worst first.
const (
	Fix      Kind = "fix"
	Breaking Kind = "breaking"
	Improve  Kind = "improve"
	Look     Kind = "look"
)

var order = []Kind{Fix, Breaking, Improve, Look}

// Report is the whole result. Its JSON form stays the same within a main version.
type Report struct {
	Format    int    `json:"format"`
	Program   string `json:"program"`
	RulesDate string `json:"rules_date"`
	Server    Server `json:"server"`
	Exit      int    `json:"exit"`

	Findings  []Finding   `json:"findings"`
	Passed    int         `json:"passed"`
	NotTested []NotTested `json:"not_tested"`
	// Missing says what should have been tested and could not. With it the build is never green.
	Missing  []string     `json:"missing,omitempty"`
	Ignored  []run.Ignore `json:"ignored,omitempty"`
	Baseline *Hidden      `json:"baseline,omitempty"`

	Connect *connect.Report `json:"connect,omitempty"`
	Changes *compare.Result `json:"changes,omitempty"`
	Better  []string        `json:"better,omitempty"`
	Worse   []string        `json:"worse,omitempty"`
	Tests   []run.Result    `json:"tests,omitempty"`

	targets []check.Target
	failOn  string
}

// Server is what was tested.
type Server struct {
	Name     string   `json:"name"`
	Version  string   `json:"version"`
	Address  string   `json:"address,omitempty"`
	Command  string   `json:"command,omitempty"`
	Tools    int      `json:"tools"`
	Tokens   int      `json:"tokens"`
	Listed   bool     `json:"listed"`
	Heaviest []Weight `json:"heaviest,omitempty"`
}

// Weight is the size of one tool.
type Weight struct {
	Tool   string `json:"tool"`
	Tokens int    `json:"tokens"`
}

// Finding is one fault, with everything it is about.
type Finding struct {
	Code  string `json:"code"`
	Group string `json:"group"`
	Kind  Kind   `json:"kind"`
	// Counts says how much it counts for whom: a directory, quality, or the name of an assistant.
	Counts  map[string]rules.Level `json:"counts,omitempty"`
	Text    string                 `json:"text"`
	Items   []Item                 `json:"items,omitempty"`
	Fix     string                 `json:"fix"`
	Example string                 `json:"example,omitempty"`
	Help    []string               `json:"help,omitempty"`
	Why     string                 `json:"why"`
	Link    string                 `json:"link"`
	Sources []string               `json:"sources"`
	Logins  []string               `json:"logins,omitempty"`

	problem string
	// always says that neither a baseline nor the chosen targets hide it.
	always bool
	// calm says that it does not fail the build, although it breaks something.
	calm bool
}

// Item is one place of a finding. Both texts may come from the server.
type Item struct {
	Tool   string `json:"tool,omitempty"`
	Detail string `json:"detail,omitempty"`
	File   string `json:"file,omitempty"`
	Line   int    `json:"line,omitempty"`
	// Reason is the detail of an own test without the answer of the server.
	Reason string `json:"-"`
}

func (i Item) String() string {
	return strings.TrimSuffix(strings.TrimPrefix(i.Tool+": "+i.Detail, ": "), ": ")
}

// NotTested is a check without a result.
type NotTested struct {
	Code   string `json:"code"`
	Title  string `json:"title"`
	Reason string `json:"reason"`
}

// Hidden is what the baseline does.
type Hidden struct {
	Left  int `json:"left"`
	Fixed int `json:"fixed"`
}

// New begins a result with what the audit found.
func New(version string, f *check.Facts, found []check.Finding, targets []check.Target, failOn string) *Report {
	r := &Report{Format: 1, Program: version, RulesDate: rules.Date, Findings: []Finding{}, NotTested: []NotTested{},
		targets: targets, failOn: cmp.Or(failOn, "required")}
	if targets == nil {
		r.targets = []check.Target{check.Claude, check.ChatGPT, check.Quality}
	}
	for _, t := range f.Tools {
		if t.Hidden {
			continue
		}
		r.Server.Tokens += t.Tokens()
		r.Server.Heaviest = append(r.Server.Heaviest, Weight{t.Label(), t.Tokens()})
	}
	slices.SortStableFunc(r.Server.Heaviest, func(a, b Weight) int { return b.Tokens - a.Tokens })
	r.Server.Heaviest = r.Server.Heaviest[:min(3, len(r.Server.Heaviest))]
	r.Server.Name, r.Server.Version = check.Clean(cmp.Or(f.Server.Title, f.Server.Name), 80), check.Clean(f.Server.Version, 40)
	r.Server.Tools, r.Server.Listed = len(f.Tools), f.ToolsReason == ""
	r.Findings = append(r.Findings, r.audit(f, found)...)
	for _, x := range found {
		rule, _ := rules.Get(x.Code)
		switch x.Result {
		case check.Pass:
			r.Passed++
		case check.NotTested:
			r.NotTested = append(r.NotTested, NotTested{x.Code, rule.Passes, cmp.Or(program.Reasons[x.Reason], rules.Reasons[x.Reason], x.Reason)})
		}
	}
	return r
}

func (r *Report) audit(f *check.Facts, found []check.Finding) (out []Finding) {
	tools := check.ByTool(f, found)
	for _, x := range found {
		if !x.Failed() {
			continue
		}
		rule, _ := rules.Get(x.Code)
		parts := tools[x.Code]
		if parts == nil {
			parts = []check.Finding{x}
		}
		// The same fault in many tools is one finding.
		groups := map[string]int{}
		for _, p := range parts {
			counts := map[string]rules.Level{}
			for t, l := range p.Targets {
				if slices.Contains(r.targets, t) || rule.Group == rules.Safety {
					counts[string(t)] = l
				}
			}
			if len(counts) == 0 {
				continue
			}
			key := p.Problem + fmt.Sprint(counts)
			i, known := groups[key]
			if !known {
				i = len(out)
				groups[key] = i
				n := finding(rule, rules.Problems[p.Problem], counts)
				n.problem = p.Problem
				out = append(out, n)
			}
			out[i].Items = append(out[i].Items, items(p)...)
		}
		if x.Code == "tokens_total" && len(out) > 0 && out[len(out)-1].Code == x.Code {
			out[len(out)-1].Help = check.SizeHelp(f.Tools)
		}
	}
	return out
}

func items(p check.Finding) (out []Item) {
	if p.Tool != "" && len(p.Seen) == 0 {
		return []Item{{Tool: p.Tool}}
	}
	for _, s := range p.Seen {
		i := Item{Detail: s}
		if p.Tool != "" {
			i.Tool = p.Tool
			i.Detail = strings.TrimPrefix(strings.TrimPrefix(s, p.Tool), ": ")
		}
		out = append(out, i)
	}
	return out
}

// siteOpen switches on the links to the pages of the checks, as soon as www.mcplibrary.io has them. Until then the source of a rule is the link.
const siteOpen = false

const home = "https://github.com/UnlistedRnD/mcplibrary-check"

func finding(rule rules.Rule, text string, counts map[string]rules.Level) Finding {
	f := Finding{Code: rule.Code, Group: rule.Group, Kind: Look, Counts: counts, Text: text, Fix: rule.Fix, Example: rule.Example, Why: rule.Why,
		always: rule.Group == rules.Safety}
	for _, s := range rule.Sources {
		if siteOpen || s != rules.Own {
			f.Sources = append(f.Sources, s.URL)
		}
	}
	if f.Sources == nil {
		f.Sources = []string{home}
	}
	f.Link = f.Sources[0]
	if siteOpen {
		f.Link = "https://www.mcplibrary.io/en/check/" + rule.Code
	}
	for _, l := range counts {
		if l == rules.Required || l == rules.Advice && f.Kind == Look {
			f.Kind = map[rules.Level]Kind{rules.Required: Fix, rules.Advice: Improve}[l]
		}
	}
	return f
}

func quality(l rules.Level) map[string]rules.Level { return map[string]rules.Level{"quality": l} }

// AddProgram adds what only the program looks at.
func (r *Report) AddProgram(found []check.Finding) {
	for _, x := range found {
		rule, _ := program.Get(x.Code)
		n := finding(rule, program.Problems[x.Code], quality(rule.Quality))
		for _, s := range x.Seen {
			n.Items = append(n.Items, Item{Detail: s})
		}
		r.Findings = append(r.Findings, n)
	}
}

// AddConnect adds the result of the sign-in.
func (r *Report) AddConnect(c connect.Report) {
	r.Connect = &c
	for _, x := range c.Faults {
		rule, _ := program.Get(x.Code)
		level := rule.Quality
		if x.Advice && level == rules.Required {
			level = rules.Advice
		}
		counts := map[string]rules.Level{}
		for _, a := range x.Assistants {
			counts[strings.ToLower(a)] = level
		}
		n := finding(rule, program.Problems[x.Code], counts)
		for _, s := range x.Seen {
			n.Items = append(n.Items, Item{Detail: s})
		}
		r.Findings = append(r.Findings, n)
	}
}

// AddChanges adds the comparison with an earlier version.
func (r *Report) AddChanges(c compare.Result) {
	r.Changes = &c
	by := map[string]int{}
	for _, x := range c.Changes {
		if x.Kind == compare.Harmless {
			continue
		}
		key := x.Code + " " + string(x.Kind)
		i, known := by[key]
		if !known {
			rule, _ := program.Get(x.Code)
			n := finding(rule, program.Problems[x.Code], nil)
			n.always = true
			if x.Kind == compare.Breaking {
				n.Kind, n.calm = Breaking, c.Announced
			}
			i = len(r.Findings)
			by[key] = i
			r.Findings = append(r.Findings, n)
		}
		r.Findings[i].Items = append(r.Findings[i].Items, Item{Tool: x.Tool, Detail: x.Text})
	}
}

// AddTests adds the own tests of the maker.
func (r *Report) AddTests(results []run.Result) {
	r.Tests = append(r.Tests, results...)
	add := func(code, name, detail, reason string) {
		rule, _ := program.Get(code)
		i := slices.IndexFunc(r.Findings, func(f Finding) bool { return f.Code == code })
		if i < 0 {
			n := finding(rule, program.Problems[code], quality(rule.Quality))
			n.always = code == "own_test"
			i = len(r.Findings)
			r.Findings = append(r.Findings, n)
		}
		r.Findings[i].Items = append(r.Findings[i].Items, Item{Tool: name, Detail: detail, Reason: reason})
	}
	for _, t := range results {
		switch {
		case t.Skipped:
		case t.Problem != "":
			add("own_test", t.Name, t.Problem, t.Reason)
		case t.MS >= 240_000:
			add("answer_too_slow", t.Name, fmt.Sprintf("%d seconds", t.MS/1000), "")
		case t.Tokens >= 10_000 || t.Chars > 150_000:
			add("answer_too_long", t.Name, fmt.Sprintf("about %d tokens", t.Tokens), "")
		}
	}
}

// Ignore takes out what the maker decided, and lists it.
func (r *Report) Ignore(rules []run.Ignore) {
	for _, i := range rules {
		used := false
		for n := range r.Findings {
			f := &r.Findings[n]
			if f.Code != i.Check {
				continue
			}
			before := len(f.Items)
			if i.Tool == "" {
				f.Items, f.Kind = nil, ""
				used = true
				continue
			}
			f.Items = slices.DeleteFunc(f.Items, func(x Item) bool { return x.Tool == i.Tool || x.Tool == "" && strings.HasPrefix(x.Detail, i.Tool+": ") })
			if len(f.Items) < before {
				used = true
				if len(f.Items) == 0 {
					f.Kind = ""
				}
			}
		}
		if used {
			r.Ignored = append(r.Ignored, i)
		}
	}
	r.Findings = slices.DeleteFunc(r.Findings, func(f Finding) bool { return f.Kind == "" })
}

// Untested is the result when there was no server to test.
func Untested(version, why string) *Report {
	r := New(version, &check.Facts{ToolsReason: "not_started"}, nil, nil, "")
	r.Missing = []string{why}
	r.Finish()
	return r
}

// Finish sorts the findings and decides the exit code.
func (r *Report) Finish() {
	slices.SortStableFunc(r.Findings, func(a, b Finding) int { return slices.Index(order, a.Kind) - slices.Index(order, b.Kind) })
	r.Exit = 0
	if slices.ContainsFunc(r.Findings, r.Fails) {
		r.Exit = 1
	} else if r.Missing != nil {
		r.Exit = 2
	}
}

// Fails says that a finding stops the build.
func (r *Report) Fails(f Finding) bool {
	switch r.failOn {
	case "never":
		return false
	case "breaking":
		return f.Kind == Breaking && !f.calm || f.Code == "own_test"
	case "advice":
		return f.Kind == Fix || f.Kind == Improve || f.Kind == Breaking && !f.calm
	}
	return f.Kind == Fix || f.Kind == Breaking && !f.calm
}

// Merge adds the result of another login. What both have is shown once.
func (r *Report) Merge(login string, first string, other *Report) {
	same := func(a, b Finding) bool {
		return a.Code == b.Code && a.problem == b.problem && a.Kind == b.Kind && maps.Equal(a.Counts, b.Counts)
	}
	for _, f := range other.Findings {
		var fresh []Item
		known := false
		for _, mine := range r.Findings {
			if !same(mine, f) {
				continue
			}
			known = known || len(f.Items) == 0
			for _, i := range f.Items {
				if !slices.Contains(mine.Items, i) {
					fresh = append(fresh, i)
				}
			}
			known = known || fresh == nil
			break
		}
		if known {
			continue
		}
		if fresh != nil {
			f.Items = fresh
		}
		f.Logins = []string{login}
		r.Findings = append(r.Findings, f)
	}
	for i, mine := range r.Findings {
		if mine.Logins == nil && !slices.ContainsFunc(other.Findings, func(f Finding) bool { return same(mine, f) }) {
			r.Findings[i].Logins = []string{first}
		}
	}
	r.Tests = append(r.Tests, other.Tests...)
}

// Moved compares the checks of an earlier tool list with those of now.
func (r *Report) Moved(before *Report) {
	keys := func(x *Report) map[string]string {
		out := map[string]string{}
		for _, f := range x.Findings {
			if f.Group != rules.Tools && f.Group != rules.Safety {
				continue
			}
			for _, i := range f.Items {
				if i.Tool != "" {
					out[f.Code+" "+i.Tool] = i.Tool
				}
			}
		}
		return out
	}
	was, is := keys(before), keys(r)
	for _, k := range slices.Sorted(maps.Keys(was)) {
		if _, still := is[k]; !still {
			r.Better = append(r.Better, k)
		}
	}
	for _, k := range slices.Sorted(maps.Keys(is)) {
		if _, old := was[k]; !old {
			r.Worse = append(r.Worse, k)
		}
	}
}

// Row is one line of the summary.
type Row struct{ Name, Text string }

// Rows returns the summary.
func (r *Report) Rows() (out []Row) {
	if c := r.Connect; c != nil {
		works, tested := 0, 0
		stops := ""
		for _, a := range c.Assistants {
			if a.Name == "strict" || a.Reason != "" {
				continue
			}
			tested++
			if a.Works {
				works++
			} else if stops == "" {
				stops = a.Title + " stops at " + a.Failed
			}
		}
		text := fmt.Sprintf("works with %d of %d assistants", works, tested)
		if c.Local && works > 0 {
			text = fmt.Sprintf("would work with %d of %d assistants once it has a public address", works, tested)
		}
		early := works > 0 && !c.SignedIn && !r.Server.Listed
		if early {
			text = fmt.Sprintf("up to the sign-in page for %d of %d assistants", works, tested)
		}
		switch {
		case tested == 0:
			text = "not tested"
		case works < tested:
			text += "; " + stops
		case early && !c.Alone:
			text += "; the rest: mcplibrary connect --keep-login, then check again"
		}
		out = append(out, Row{"Connect", text})
	}
	for _, t := range r.targets {
		if r.Connect != nil && r.Connect.Alone {
			break // connect only tests the sign-in
		}
		name := map[check.Target]string{check.Claude: "Claude directory", check.ChatGPT: "ChatGPT directory", check.Quality: "Quality"}[t]
		out = append(out, Row{name, r.count(string(t))})
	}
	if r.Server.Tools > 0 {
		text := fmt.Sprintf("%s of 10,000 tokens", thousands(r.Server.Tokens))
		if r.Server.Tokens >= 10_000 {
			text = fmt.Sprintf("%s tokens, 10,000 are advised", thousands(r.Server.Tokens))
		}
		var heavy []string
		for _, w := range r.Server.Heaviest {
			heavy = append(heavy, fmt.Sprintf("%s %s", w.Tool, thousands(w.Tokens)))
		}
		out = append(out, Row{"Tool list", text + "; heaviest: " + strings.Join(heavy, ", ")})
	}
	if c := r.Changes; c != nil {
		n := 0
		for _, x := range c.Changes {
			if x.Kind == compare.Look {
				n++
			}
		}
		text := "nothing breaks"
		if b := c.Breaks(); b > 0 {
			text = plural(b, "breaking change")
		} else if c.Partly != nil {
			text = "nothing breaks as far as it was compared"
		}
		if n > 0 {
			text += fmt.Sprintf(", %d to look at", n)
		}
		out = append(out, Row{strings.TrimSpace("Since " + check.Clean(c.From, 30)), text})
	}
	if len(r.Tests) > 0 {
		passed, off := 0, 0
		for _, t := range r.Tests {
			if t.Passed {
				passed++
			}
			if t.Skipped {
				off++
			}
		}
		text := fmt.Sprintf("%d of %d passed", passed, len(r.Tests)-off)
		if off == len(r.Tests) {
			text = "none yet"
		}
		if off > 0 {
			text += fmt.Sprintf(", %d switched off", off)
		}
		out = append(out, Row{"Your own tests", text})
	}
	return out
}

// count counts each check once for a target, with its worst level, as the website does.
func (r *Report) count(target string) string {
	worst := map[string]Kind{}
	for _, f := range r.Findings {
		if _, website := rules.Get(f.Code); !website && target != "quality" {
			continue
		}
		var k Kind
		switch f.Counts[target] {
		case rules.Required:
			k = Fix
		case rules.Advice:
			k = Improve
		case rules.Look:
			k = Look
		default:
			continue
		}
		if old, known := worst[f.Code]; !known || slices.Index(order, k) < slices.Index(order, old) {
			worst[f.Code] = k
		}
	}
	n := map[Kind]int{}
	for _, k := range worst {
		n[k]++
	}
	var parts []string
	for _, k := range []Kind{Fix, Improve, Look} {
		if n[k] > 0 {
			parts = append(parts, fmt.Sprintf("%d to %s", n[k], map[Kind]string{Fix: "fix", Improve: "improve", Look: "look at"}[k]))
		}
	}
	if parts == nil {
		if !r.Server.Listed {
			return "nothing found so far; the tools were not seen"
		}
		return "nothing to fix"
	}
	return strings.Join(parts, ", ")
}

func plural(n int, what string) string {
	if n == 1 {
		return "1 " + what
	}
	return fmt.Sprintf("%d %ss", n, what)
}

func thousands(n int) string {
	s := fmt.Sprint(n)
	for i := len(s) - 3; i > 0; i -= 3 {
		s = s[:i] + "," + s[i:]
	}
	return s
}
