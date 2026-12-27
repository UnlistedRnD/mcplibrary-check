// Package check holds the checks of an MCP server as pure functions: facts in, findings out. It uses no network and no clock.
package check

import (
	"cmp"
	"slices"

	"github.com/UnlistedRnD/mcplibrary-check/rules"
)

// Target is somebody a check counts for.
type Target string

// The targets of an audit.
const (
	Claude  Target = "claude"
	ChatGPT Target = "chatgpt"
	Quality Target = "quality"
)

// Result is the kind of a finding.
type Result string

// The kinds of findings.
const (
	Pass      Result = "pass"
	Fix       Result = "fix"
	Improve   Result = "improve"
	Look      Result = "look"
	NotTested Result = "not_tested"
)

// Finding is the result of one check.
type Finding struct {
	// Code is the code of the rule; its texts are in the package rules.
	Code  string `json:"code"`
	Group string `json:"group"`
	// Result is the most serious kind over all targets.
	Result Result `json:"result"`
	// Targets says how much the finding counts for whom.
	Targets map[Target]rules.Level `json:"targets"`
	// Problem says what exactly is wrong; its text is rules.Problems[Problem].
	Problem string `json:"problem,omitempty"`
	// Reason says why it was not tested; its text is rules.Reasons[Reason].
	Reason string `json:"reason,omitempty"`
	// Seen is the evidence as plain text. It may come from the server and is not trusted.
	Seen    []string `json:"seen,omitempty"`
	Sources []string `json:"sources"`
	// Tool is only set by ByTool.
	Tool string `json:"-"`
}

// Part is a group of facts that become known together.
type Part int

// The parts of an audit, in no fixed order.
const (
	// ServerPart needs the endpoint and the tool list.
	ServerPart Part = iota
	// PackagePart needs the package and the repository.
	PackagePart
	// PapersPart needs everything.
	PapersPart
)

// outcome is what a check says before the levels of its rule are applied.
type outcome struct {
	failed  bool
	problem string
	reason  string
	seen    []string
	// more counts evidence that was not kept.
	more int
	// atMost lowers the level, for what is less serious or less certain than the rule.
	atMost rules.Level
	// only limits the outcome to these targets.
	only []Target
}

func pass(seen ...string) outcome { return outcome{seen: seen} }

func skip(reason string) outcome { return outcome{reason: reason} }

func fail(problem string, seen ...string) outcome {
	return outcome{failed: true, problem: problem, seen: seen}
}

func advise(problem string, seen ...string) outcome {
	return outcome{failed: true, problem: problem, seen: seen, atMost: rules.Advice}
}

func look(problem string, seen ...string) outcome {
	return outcome{failed: true, problem: problem, seen: seen, atMost: rules.Look}
}

func (o outcome) with(lists ...evidence) outcome {
	for _, e := range lists {
		o.seen = append(o.seen, e.lines...)
		o.more += e.n - len(e.lines)
	}
	return o
}

func (o outcome) forOnly(t ...Target) outcome {
	o.only = t
	return o
}

type entry struct {
	code string
	part Part
	run  func(*Facts) outcome
}

var entries = slices.Concat(connectionChecks, signInChecks, toolChecks, safetyChecks, packageChecks, paperChecks)

// Evaluate runs the checks of the given parts, all without any, in the order of the rules.
func Evaluate(f *Facts, parts ...Part) []Finding {
	var out []Finding
	for _, e := range entries {
		if len(parts) == 0 || slices.Contains(parts, e.part) {
			rule, _ := rules.Get(e.code)
			out = append(out, finding(rule, e.run(f)))
		}
	}
	return out
}

var weight = map[rules.Level]int{rules.None: 0, rules.Look: 1, rules.Advice: 2, rules.Required: 3}

var kinds = map[rules.Level]Result{rules.Look: Look, rules.Advice: Improve, rules.Required: Fix}

func finding(rule rules.Rule, o outcome) Finding {
	f := Finding{Code: rule.Code, Group: rule.Group, Result: Pass, Targets: map[Target]rules.Level{},
		Problem: o.problem, Reason: o.reason, Seen: clean(o.seen, o.more)}
	for _, s := range rule.Sources {
		f.Sources = append(f.Sources, s.URL)
	}
	strongest := rules.None
	for target, level := range map[Target]rules.Level{Claude: rule.Claude, ChatGPT: rule.ChatGPT, Quality: rule.Quality} {
		if o.only != nil && !slices.Contains(o.only, target) {
			continue
		}
		if o.atMost != rules.None && weight[level] > weight[o.atMost] {
			level = o.atMost
		}
		if level == rules.None {
			continue
		}
		f.Targets[target] = level
		if weight[level] > weight[strongest] {
			strongest = level
		}
	}
	switch {
	case o.reason != "":
		f.Result = NotTested
	case o.failed:
		f.Result = kinds[strongest]
	}
	return f
}

// Count is one line of the result page.
type Count struct {
	Fix, Improve, Look, Pass, NotTested int
}

// Summary counts the findings for each target.
func Summary(findings []Finding) map[Target]Count {
	out := map[Target]Count{Claude: {}, ChatGPT: {}, Quality: {}}
	for _, f := range findings {
		for target, level := range f.Targets {
			c := out[target]
			kind := f.Result
			if kind != Pass && kind != NotTested {
				kind = kinds[level]
			}
			switch kind {
			case Fix:
				c.Fix++
			case Improve:
				c.Improve++
			case Look:
				c.Look++
			case Pass:
				c.Pass++
			case NotTested:
				c.NotTested++
			}
			out[target] = c
		}
	}
	return out
}

// Sort puts findings into the order of the rules.
func Sort(findings []Finding) {
	place := make(map[string]int, len(rules.All))
	for i, r := range rules.All {
		place[r.Code] = i
	}
	slices.SortFunc(findings, func(a, b Finding) int { return cmp.Compare(place[a.Code], place[b.Code]) })
}
