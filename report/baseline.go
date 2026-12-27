package report

import (
	"encoding/json"
	"errors"
	"regexp"
	"slices"
	"strings"
)

// BaselineFile is the name of the baseline.
const BaselineFile = "mcplibrary.baseline.json"

// Baseline holds the findings a project had when it began.
type Baseline struct {
	Format   int     `json:"format"`
	Findings []Known `json:"findings"`
}

// Known is one place that was already there.
type Known struct {
	Check  string `json:"check"`
	Tool   string `json:"tool,omitempty"`
	Detail string `json:"detail,omitempty"`
}

// ReadBaseline reads the file.
func ReadBaseline(b []byte) (Baseline, error) {
	var out Baseline
	if json.Unmarshal(b, &out) != nil || out.Format != 1 {
		return out, errors.New(BaselineFile + " is not a file of mcplibrary baseline")
	}
	return out, nil
}

// JSON writes the file, one finding in each line.
func (b Baseline) JSON() []byte {
	var s strings.Builder
	s.WriteString("{\n  \"format\": 1,\n  \"findings\": [")
	for i, k := range b.Findings {
		line, _ := json.Marshal(k)
		if i > 0 {
			s.WriteByte(',')
		}
		s.WriteString("\n    ")
		s.Write(line)
	}
	s.WriteString("\n  ]\n}\n")
	return []byte(s.String())
}

// number is a number that stands alone, such as a count of tokens. It may change without a new fault.
var number = regexp.MustCompile(`\b\d[\d.,]*\b`)

// known returns one entry for each part of an item, because a tool may get one more input without a description.
func known(code string, i Item) (out []Known) {
	for part := range strings.SplitSeq(i.Detail, ", ") {
		out = append(out, Known{code, i.Tool, number.ReplaceAllString(part, "#")})
	}
	return out
}

// Open returns everything that a baseline may hold: not what is about safety, what breaks, or an own test.
func (r *Report) Open() Baseline {
	b := Baseline{Format: 1, Findings: []Known{}}
	for _, f := range r.Findings {
		if f.always {
			continue
		}
		items := f.Items
		if len(items) == 0 {
			items = []Item{{}}
		}
		for _, i := range items {
			for _, k := range known(f.Code, i) {
				if !slices.Contains(b.Findings, k) {
					b.Findings = append(b.Findings, k)
				}
			}
		}
	}
	slices.SortFunc(b.Findings, func(x, y Known) int {
		return strings.Compare(x.Check+"\x00"+x.Tool+"\x00"+x.Detail, y.Check+"\x00"+y.Tool+"\x00"+y.Detail)
	})
	return b
}

// Still returns the part of the baseline that is still open, or that could not be looked at this time.
func (r *Report) Still(b Baseline) Baseline {
	open := r.Open()
	out := Baseline{Format: 1, Findings: []Known{}}
	for _, k := range b.Findings {
		untested := slices.ContainsFunc(r.NotTested, func(n NotTested) bool { return n.Code == k.Check })
		if untested || slices.Contains(open.Findings, k) {
			out.Findings = append(out.Findings, k)
		}
	}
	return out
}

// Use hides what the baseline knows.
func (r *Report) Use(b Baseline) {
	still := r.Still(b)
	r.Baseline = &Hidden{Left: len(still.Findings), Fixed: len(b.Findings) - len(still.Findings)}
	r.Findings = slices.DeleteFunc(r.Findings, func(f Finding) bool {
		return !f.always && len(f.Items) == 0 && slices.Contains(b.Findings, Known{Check: f.Code})
	})
	for n := range r.Findings {
		f := &r.Findings[n]
		if f.always || len(f.Items) == 0 {
			continue
		}
		var fresh []Item
		for _, i := range f.Items {
			var parts []string
			for j, part := range strings.Split(i.Detail, ", ") {
				if !slices.Contains(b.Findings, known(f.Code, i)[j]) {
					parts = append(parts, part)
				}
			}
			if parts != nil {
				i.Detail = strings.Join(parts, ", ")
				fresh = append(fresh, i)
			}
		}
		f.Items = fresh
		if fresh == nil {
			f.Kind = ""
		}
	}
	r.Findings = slices.DeleteFunc(r.Findings, func(f Finding) bool { return f.Kind == "" })
}
