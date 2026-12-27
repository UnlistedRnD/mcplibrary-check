package report

import (
	"fmt"
	"io"
	"strings"
	"unicode/utf8"

	"github.com/UnlistedRnD/mcplibrary-check/rules"
)

// Style decides about the output for people.
type Style struct {
	Colour  bool
	Verbose bool
	// Again is the command that shows everything.
	Again string
}

const (
	most      = 10 // findings before the rest is only counted
	mostItems = 6  // places of one finding
)

// Terminal writes the result for a person.
func (r *Report) Terminal(w io.Writer, s Style) {
	paint := func(code, text string) string {
		if !s.Colour {
			return text
		}
		return "\x1b[" + code + "m" + text + "\x1b[0m"
	}
	var b strings.Builder
	head := []string{"mcplibrary " + r.Program}
	if name := strings.TrimSpace(r.Server.Name + " " + r.Server.Version); name != "" {
		head = append(head, name)
	}
	if r.Server.Listed {
		head = append(head, plural(r.Server.Tools, "tool"), thousands(r.Server.Tokens)+" tokens")
	}
	fmt.Fprintf(&b, "%s\n\n", paint("1", strings.Join(head, "   ")))
	for _, row := range r.Rows() {
		fmt.Fprintf(&b, "  %-20s %s\n", row.Name, row.Text)
	}
	b.WriteByte('\n')

	labels := map[Kind][2]string{Fix: {"FIX", "1;31"}, Breaking: {"BREAKING", "1;35"}, Improve: {"IMPROVE", "33"}, Look: {"LOOK", "36"}}
	for n, f := range r.Findings {
		if n == most && !s.Verbose {
			fmt.Fprintf(&b, "  and %d more\n\n", len(r.Findings)-most)
			break
		}
		l := labels[f.Kind]
		fmt.Fprintf(&b, "  %s  %s  %s%s\n", paint(l[1], l[0]), paint("1", f.Code), f.Text, paint("2", whom(f)))
		for _, line := range places(f, s.Verbose) {
			fmt.Fprintf(&b, "       %s\n", line)
		}
		for _, h := range f.Help {
			fmt.Fprintf(&b, "       %s  %s\n", paint("2", "size"), h)
		}
		fmt.Fprintf(&b, "       %s   %s\n", paint("2", "do"), f.Fix)
		if f.Example != "" {
			fmt.Fprintf(&b, "       %s  %s\n", paint("2", "add"), f.Example)
		}
		fmt.Fprintf(&b, "       %s  %s\n", paint("2", "why"), f.Why)
		if s.Verbose {
			fmt.Fprintf(&b, "       %s %s\n", paint("2", "from"), strings.Join(f.Sources, " "))
		}
		if siteOpen {
			fmt.Fprintf(&b, "       %s %s\n", paint("2", "page"), f.Link)
		}
		b.WriteByte('\n')
	}
	for _, m := range r.Missing {
		fmt.Fprintf(&b, "  %s  %s\n", paint("1;31", "NOT TESTED"), m)
	}
	for _, i := range r.Ignored {
		fmt.Fprintf(&b, "  ignored  %s  %s: %s\n", i.Check, orAll(i.Tool), i.Reason)
	}
	if h := r.Baseline; h != nil {
		fmt.Fprintf(&b, "  %d left in the baseline", h.Left)
		if h.Fixed > 0 {
			fmt.Fprintf(&b, ", %d fixed: mcplibrary baseline takes them out", h.Fixed)
		}
		b.WriteByte('\n')
	}
	if s.Verbose {
		for _, n := range r.NotTested {
			fmt.Fprintf(&b, "  %s  %s  %s. %s\n", paint("2", "not tested"), n.Code, n.Title, n.Reason)
		}
	}
	fmt.Fprintf(&b, "  %d passed, %d not tested%s", r.Passed, len(r.NotTested), r.mainReason())
	if !s.Verbose && s.Again != "" {
		fmt.Fprintf(&b, ". Details: %s", s.Again)
	}
	fmt.Fprintf(&b, "\n")
	_, _ = io.WriteString(w, b.String())
}

func orAll(tool string) string {
	if tool == "" {
		return "all tools"
	}
	return tool
}

// mainReason names a missing sign-in, because that is what a person can change.
func (r *Report) mainReason() string {
	for _, n := range r.NotTested {
		if strings.HasPrefix(n.Reason, "This needs a sign-in") {
			return " (sign-in needed)"
		}
	}
	return ""
}

// whom names those for whom it counts, and says where it counts less than the word in front of the finding.
func whom(f Finding) string {
	var names []string
	for _, n := range []string{"claude", "chatgpt", "claude code", "grok build", "the bare standard"} {
		if l, ok := f.Counts[n]; ok {
			switch {
			case l == rules.Look && f.Kind != Look:
				n += " (look)"
			case l == rules.Advice && f.Kind == Fix:
				n += " (improve)"
			}
			names = append(names, n)
		}
	}
	if f.Logins != nil {
		names = append(names, "login "+strings.Join(f.Logins, ", "))
	}
	if names == nil {
		return ""
	}
	return "   " + strings.Join(names, ", ")
}

// places shows names without details in one line, everything else line by line.
func places(f Finding, all bool) (lines []string) {
	limit := mostItems
	if all {
		limit = len(f.Items)
	}
	shown := f.Items[:min(limit, len(f.Items))]
	names := true
	for _, i := range shown {
		names = names && i.Detail == "" && i.File == ""
	}
	if names && len(shown) > 0 {
		var list []string
		for _, i := range shown {
			list = append(list, i.Tool)
		}
		lines = append(lines, strings.Join(list, ", "))
	} else {
		for _, i := range shown {
			line := i.String()
			if !all && utf8.RuneCountInString(line) > 160 {
				line = string([]rune(line)[:160]) + "..."
			}
			if i.File != "" {
				line += fmt.Sprintf("   %s:%d", i.File, i.Line)
			}
			lines = append(lines, line)
		}
	}
	if rest := len(f.Items) - len(shown); rest > 0 {
		lines = append(lines, fmt.Sprintf("and %d more", rest))
	}
	return lines
}
