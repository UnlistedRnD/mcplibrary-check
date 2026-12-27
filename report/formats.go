package report

import (
	"cmp"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"io"
	"maps"
	"net/url"
	"slices"
	"strings"
)

// JSON writes the result for programs.
func (r *Report) JSON(w io.Writer) error { return indent(w, r) }

func indent(w io.Writer, v any) error {
	e := json.NewEncoder(w)
	e.SetIndent("", "  ")
	return e.Encode(v)
}

type message struct {
	Text string `json:"text"`
}

type sarifRule struct {
	ID    string  `json:"id"`
	Short message `json:"shortDescription"`
	Full  message `json:"fullDescription"`
	Help  message `json:"help"`
	Link  string  `json:"helpUri"`
}

type sarifResult struct {
	Rule      string            `json:"ruleId"`
	Level     string            `json:"level"`
	Message   message           `json:"message"`
	Locations []sarifLocation   `json:"locations"`
	Prints    map[string]string `json:"partialFingerprints"`
}

type sarifLocation struct {
	Physical struct {
		Artifact struct {
			URI string `json:"uri"`
		} `json:"artifactLocation"`
		Region struct {
			Line int `json:"startLine"`
		} `json:"region"`
	} `json:"physicalLocation"`
}

// SARIF writes the findings for the code scanning of GitHub. It needs a file for each, so what stands nowhere is shown at the file anywhere.
func (r *Report) SARIF(w io.Writer, anywhere string) error {
	rulesOf := map[string]sarifRule{}
	results := []sarifResult{}
	levels := map[Kind]string{Fix: "error", Breaking: "error", Improve: "warning", Look: "note"}
	for _, f := range r.Findings {
		rulesOf[f.Code] = sarifRule{f.Code, message{cmp.Or(f.Text, f.Code)}, message{f.Why}, message{f.Fix}, f.Link}
		items := f.Items
		if len(items) == 0 {
			items = []Item{{}}
		}
		for _, i := range items {
			text := f.Text
			if s := i.String(); s != "" {
				text += " " + s
			}
			sum := sha256.Sum256([]byte(f.Code + "\x00" + i.Tool + "\x00" + number.ReplaceAllString(i.Detail, "#")))
			x := sarifResult{Rule: f.Code, Level: levels[f.Kind], Message: message{noLinks(text + ". " + f.Fix)}, Prints: map[string]string{"mcplibrary/v1": hex.EncodeToString(sum[:16])}}
			var at sarifLocation
			at.Physical.Artifact.URI, at.Physical.Region.Line = (&url.URL{Path: cmp.Or(i.File, anywhere)}).String(), max(1, i.Line)
			x.Locations = []sarifLocation{at}
			results = append(results, x)
		}
	}
	known := append([]sarifRule{}, slices.SortedFunc(maps.Values(rulesOf), func(a, b sarifRule) int { return strings.Compare(a.ID, b.ID) })...) // never null
	driver := map[string]any{"name": "MCP Library Check", "version": r.Program, "informationUri": home,
		"rules": known}
	one := map[string]any{"tool": map[string]any{"driver": driver}, "results": results}
	if r.Missing != nil {
		notes := []any{}
		for _, m := range r.Missing {
			notes = append(notes, map[string]any{"level": "error", "message": message{noLinks(m)}})
		}
		one["invocations"] = []any{map[string]any{"executionSuccessful": false, "toolExecutionNotifications": notes}}
	}
	return indent(w, map[string]any{"$schema": "https://json.schemastore.org/sarif-2.1.0.json", "version": "2.1.0", "runs": []any{one}})
}

// noLinks breaks [text](address), which a viewer of SARIF may show as a link. A name of the server stands in it.
func noLinks(s string) string { return strings.ReplaceAll(s, "](", "] (") }

type junitCase struct {
	Class   string `xml:"classname,attr"`
	Name    string `xml:"name,attr"`
	Failure *struct {
		Message string `xml:"message,attr"`
		Text    string `xml:",chardata"`
	} `xml:"failure,omitempty"`
	Skipped *struct {
		Message string `xml:"message,attr"`
	} `xml:"skipped,omitempty"`
	Out string `xml:"system-out,omitempty"`
}

// JUnit writes one test for each finding and each check without a result. Only what stops the build is a failure.
func (r *Report) JUnit(w io.Writer) error {
	suite := struct {
		XMLName  xml.Name    `xml:"testsuite"`
		Name     string      `xml:"name,attr"`
		Tests    int         `xml:"tests,attr"`
		Failures int         `xml:"failures,attr"`
		Errors   int         `xml:"errors,attr"` // always 0, but Jenkins asks for it
		Skipped  int         `xml:"skipped,attr"`
		Cases    []junitCase `xml:"testcase"`
	}{Name: "MCP Library Check"}
	for _, f := range r.Findings {
		c := junitCase{Class: "mcplibrary." + f.Group, Name: f.Code}
		lines := append([]string{f.Text}, places(f, true)...)
		text := strings.Join(append(lines, f.Fix, f.Why, f.Link), "\n")
		if r.Fails(f) {
			c.Failure = &struct {
				Message string `xml:"message,attr"`
				Text    string `xml:",chardata"`
			}{f.Text, text}
			suite.Failures++
		} else {
			c.Out = text
		}
		suite.Cases = append(suite.Cases, c)
	}
	for _, n := range r.NotTested {
		suite.Cases = append(suite.Cases, junitCase{Class: "mcplibrary", Name: n.Code, Skipped: &struct {
			Message string `xml:"message,attr"`
		}{n.Reason}})
		suite.Skipped++
	}
	for _, m := range r.Missing {
		suite.Cases = append(suite.Cases, junitCase{Class: "mcplibrary", Name: "could not be tested", Failure: &struct {
			Message string `xml:"message,attr"`
			Text    string `xml:",chardata"`
		}{m, m}})
		suite.Failures++
	}
	for _, t := range r.Tests {
		if t.Passed {
			suite.Cases = append(suite.Cases, junitCase{Class: "mcplibrary.tests", Name: t.Name})
		}
	}
	if suite.Cases == nil {
		suite.Cases = []junitCase{{Class: "mcplibrary", Name: "check"}}
	}
	suite.Tests = len(suite.Cases)
	if _, err := io.WriteString(w, xml.Header); err != nil {
		return err
	}
	e := xml.NewEncoder(w)
	e.Indent("", "  ")
	if err := e.Encode(suite); err != nil {
		return err
	}
	_, err := io.WriteString(w, "\n")
	return err
}
