package compare

import (
	"context"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"slices"
	"strings"
	"testing"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

func snap(t *testing.T, version, tools string) Snapshot {
	t.Helper()
	list, _, err := check.ParseTools([]byte(tools))
	if err != nil {
		t.Fatal(err)
	}
	s, err := New("demo", version, list, nil, nil, strings.TrimSpace)
	if err != nil {
		t.Fatal(err)
	}
	b, err := s.JSON()
	if err != nil {
		t.Fatal(err)
	}
	if s, err = Read(b); err != nil {
		t.Fatal(err)
	}
	return s
}

func tool(input string) string {
	return `[{"name":"run","description":"Runs","inputSchema":{"type":"object",` + input + `}}]`
}

func TestCompare(t *testing.T) {
	for name, c := range map[string]struct {
		before, after string
		kind          Kind
		code, text    string
	}{
		"same":              {tool(`"properties":{"a":{"type":"string"}}`), tool(`"properties":{"a":{"type":"string"}}`), "", "", ""},
		"order of keys":     {`[{"name":"a","description":"x"}]`, `[{"description":"x","name":"a"}]`, "", "", ""},
		"tool gone":         {`[{"name":"a"},{"name":"b"}]`, `[{"name":"b"}]`, Breaking, "tool_removed", "is gone"},
		"tool renamed":      {`[{"name":"a","description":"x"}]`, `[{"name":"b","description":"x"}]`, Breaking, "tool_removed", "is called b now"},
		"new tool":          {`[{"name":"a","description":"twenty letters and more, twenty letters and more, twenty letters"}]`, `[{"name":"a","description":"twenty letters and more, twenty letters and more, twenty letters"},{"name":"b"}]`, Harmless, "", "new tool"},
		"new required":      {tool(`"properties":{}`), tool(`"properties":{"s":{}},"required":["s"]`), Breaking, "input_required", `new required input "s"`},
		"now required":      {tool(`"properties":{"s":{}}`), tool(`"properties":{"s":{}},"required":["s"]`), Breaking, "input_required", "is required now"},
		"new optional":      {tool(`"properties":{}`), tool(`"properties":{"s":{}}`), Harmless, "", "new optional input"},
		"input gone":        {tool(`"properties":{"s":{}}`), tool(`"properties":{}`), Breaking, "input_removed", `"s" is gone`},
		"type":              {tool(`"properties":{"s":{"type":"string"}}`), tool(`"properties":{"s":{"type":"number"}}`), Breaking, "type_changed", "was string and is number"},
		"wider type":        {tool(`"properties":{"s":{"type":"integer"}}`), tool(`"properties":{"s":{"type":["number","string"]}}`), "", "", ""},
		"narrower number":   {tool(`"properties":{"s":{"type":"number"}}`), tool(`"properties":{"s":{"type":"integer"}}`), Breaking, "type_changed", ""},
		"through choices":   {tool(`"properties":{"s":{"type":"string"}}`), tool(`"properties":{"s":{"anyOf":[{"type":"string"},{"type":"null"}]}}`), "", "", ""},
		"through reference": {tool(`"properties":{"s":{"$ref":"#/$defs/a"}},"$defs":{"a":{"type":"string"}}`), tool(`"properties":{"s":{"$ref":"#/$defs/a"}},"$defs":{"a":{"type":"boolean"}}`), Breaking, "type_changed", ""},
		"endless reference": {tool(`"properties":{"s":{"$ref":"#/$defs/a"}},"$defs":{"a":{"$ref":"#/$defs/a"}}`), tool(`"properties":{"s":{"$ref":"#/$defs/a"}},"$defs":{"a":{"$ref":"#/$defs/a"}}`), "", "", ""},
		"nested":            {tool(`"properties":{"s":{"items":{"properties":{"x":{}}}}}`), tool(`"properties":{"s":{"items":{"properties":{}}}}`), Breaking, "input_removed", `"s[].x"`},
		"fewer values":      {tool(`"properties":{"s":{"enum":["a","b"]}}`), tool(`"properties":{"s":{"enum":["a"]}}`), Breaking, "values_fewer", `"b"`},
		"more values":       {tool(`"properties":{"s":{"enum":["a"]}}`), tool(`"properties":{"s":{"enum":["a","b"]}}`), "", "", ""},
		"smaller maximum":   {tool(`"properties":{"s":{"maximum":100}}`), tool(`"properties":{"s":{"maximum":50}}`), Breaking, "limit_smaller", "100 and is 50"},
		"larger maximum":    {tool(`"properties":{"s":{"maximum":50}}`), tool(`"properties":{"s":{"maximum":100}}`), "", "", ""},
		"no limit of Zod":   {tool(`"properties":{"s":{"type":"integer"}}`), tool(`"properties":{"s":{"type":"integer","minimum":-9007199254740991,"maximum":9007199254740991}}`), "", "", ""},
		"a limit after it":  {tool(`"properties":{"s":{"type":"integer","maximum":9007199254740991}}`), tool(`"properties":{"s":{"type":"integer","maximum":50}}`), Breaking, "limit_smaller", "new maximum of 50"},
		"no type on top":    {`[{"name":"run","description":"Runs","inputSchema":{"properties":{"s":{}}}}]`, tool(`"properties":{"s":{}}`), "", "", ""},
		"huge number":       {tool(`"properties":{"s":{"maximum":1e999999999}}`), tool(`"properties":{"s":{"maximum":1e999999998}}`), "", "", ""},
		"output gone":       {`[{"name":"a","outputSchema":{"properties":{"x":{},"y":{}}}}]`, `[{"name":"a","outputSchema":{"properties":{"x":{}}}}]`, Breaking, "output_removed", `"y"`},
		"new output":        {`[{"name":"a","description":"twenty letters and more","outputSchema":{"properties":{"x":{}}}}]`, `[{"name":"a","description":"twenty letters and more","outputSchema":{"properties":{"x":{},"y":{}}}}]`, Harmless, "", "new field"},
		"output may be null": {`[{"name":"a","outputSchema":{"properties":{"x":{"type":"string"}}}}]`,
			`[{"name":"a","outputSchema":{"properties":{"x":{"type":["string","null"]}}}}]`, Breaking, "type_changed", ""},
		"description": {`[{"name":"a","description":"x"}]`, `[{"name":"a","description":"y"}]`, Look, "description_changed", ""},
		"hint":        {`[{"name":"a","annotations":{"readOnlyHint":true}}]`, `[{"name":"a","annotations":{"readOnlyHint":false}}]`, Look, "hint_changed", ""},
	} {
		t.Run(name, func(t *testing.T) {
			r := Compare(t.Context(), snap(t, "1.0.0", c.before), snap(t, "2.0.0", c.after))
			got := r.Changes
			if c.code != "tokens_up" { // the examples are tiny, so everything grows them by a fifth
				got = nil
				for _, x := range r.Changes {
					if x.Code != "tokens_up" {
						got = append(got, x)
					}
				}
			}
			if c.kind == "" {
				if len(got) != 0 {
					t.Fatalf("%+v", got)
				}
				return
			}
			if len(got) != 1 && c.text != "is called b now" || got[0].Kind != c.kind || got[0].Code != c.code || !strings.Contains(got[0].Text, c.text) {
				t.Fatalf("%+v", got)
			}
		})
	}
}

func TestVersionTooSmall(t *testing.T) {
	a, b := `[{"name":"a"},{"name":"b"}]`, `[{"name":"b"}]`
	for _, c := range []struct {
		from, to  string
		says      bool
		announced bool
	}{{"2.0.0", "2.1.0", true, false}, {"2.0.0", "3.0.0", false, true}, {"0.4.0", "0.5.0", false, true}, {"0.4.0", "0.4.1", true, false},
		{"", "1.0.0", false, false}, {"2.0.0", "2.0.0", false, false}, {"v1.0.0", "v2.0.0-beta.1", false, true}} {
		r := Compare(t.Context(), snap(t, c.from, a), snap(t, c.to, b))
		if says := r.Changes[0].Code == "version_too_small"; says != c.says || r.Announced != c.announced || r.Breaks() != 1 {
			t.Errorf("%s to %s: %+v", c.from, c.to, r)
		}
	}
}

func TestSnapshotHidesKeysAndControlCharacters(t *testing.T) {
	key := "ghp_" + strings.Repeat("aB3dE6", 6)
	list, _, err := check.ParseTools([]byte(`[{"name":"a\u001b[2J","description":"use ` + key + `"}]`))
	if err != nil {
		t.Fatal(err)
	}
	s, _ := New("x", "1", list, nil, nil, strings.TrimSpace)
	b, _ := s.JSON()
	if strings.Contains(string(b), key) || strings.Contains(string(b), "\x1b") || !json.Valid(b) {
		t.Errorf("%s", b)
	}
	if r := Compare(t.Context(), s, Snapshot{Format: 1}); strings.ContainsRune(r.Changes[0].Tool, 0x1b) {
		t.Errorf("%q", r.Changes[0].Tool)
	}
}

func TestReadRefusesOtherFiles(t *testing.T) {
	for _, s := range []string{``, `{}`, `{"format":2,"tools":[]}`, `hello`} {
		if _, err := Read([]byte(s)); err == nil {
			t.Errorf("%q was read", s)
		}
	}
}

// A server is a stranger: definitions that point at themselves, many times over, must neither crash the command nor keep it busy.
func TestDefinitionsThatPointAtThemselves(t *testing.T) {
	var props, choices []string
	for i := range 20 {
		props = append(props, fmt.Sprintf(`"p%d":{"$ref":"#/$defs/node"}`, i))
		choices = append(choices, `{"$ref":"#/$defs/any"}`)
	}
	list := func(kind string) Snapshot {
		s, err := Read([]byte(`[{"name":"a","inputSchema":{"type":"object","properties":{"n":{"$ref":"#/$defs/node"},"c":{"$ref":"#/$defs/any"}},
			"$defs":{"node":{"type":"object","properties":{"v":{"type":"` + kind + `"},` + strings.Join(props, ",") + `}},
			"any":{"anyOf":[{"type":"` + kind + `"},` + strings.Join(choices, ",") + `]}}}}]`))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	done := make(chan Result, 1)
	go func() { done <- Compare(t.Context(), list("string"), list("number")) }()
	select {
	case r := <-done:
		if r.Breaks() != 2 {
			t.Errorf("%+v", r.Changes)
		}
	case <-time.After(20 * time.Second):
		t.Fatal("still busy")
	}
}

func TestPromptsAndRights(t *testing.T) {
	prompt := func(name string, required bool) check.Prompt {
		var p check.Prompt
		if err := json.Unmarshal(fmt.Appendf(nil, `{"name":%q,"arguments":[{"name":"city","required":%t}]}`, name, required), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	for name, c := range map[string]struct {
		before, after []check.Prompt
		was, is       []string
		kind          Kind
		code          string
	}{
		"same":             {[]check.Prompt{prompt("a", true)}, []check.Prompt{prompt("a", true)}, []string{"read"}, []string{"read"}, "", ""},
		"gone":             {[]check.Prompt{prompt("a", false)}, nil, nil, nil, Breaking, "prompt_removed"},
		"new":              {nil, []check.Prompt{prompt("a", true)}, nil, nil, "", ""},
		"required now":     {[]check.Prompt{prompt("a", false)}, []check.Prompt{prompt("a", true)}, nil, nil, Breaking, "input_required"},
		"not required now": {[]check.Prompt{prompt("a", true)}, []check.Prompt{prompt("a", false)}, nil, nil, "", ""},
		"new right":        {nil, nil, []string{"read"}, []string{"read", "write"}, Look, "right_new"},
		"right gone":       {nil, nil, []string{"read", "write"}, []string{"read"}, "", ""},
		"rights unknown":   {nil, nil, nil, []string{"read"}, "", ""},
	} {
		r := Compare(t.Context(), Snapshot{Format: 1, Version: "1.0.0", Prompts: c.before, Scopes: c.was}, Snapshot{Format: 1, Version: "2.0.0", Prompts: c.after, Scopes: c.is})
		if c.code == "" && len(r.Changes) == 0 {
			continue
		}
		if len(r.Changes) != 1 || r.Changes[0].Code != c.code || r.Changes[0].Kind != c.kind {
			t.Errorf("%s: %+v", name, r.Changes)
		}
	}
}

// TestInsideDefinitions holds changes that stand deeper than the first level, and rewritings that change nothing.
func TestInsideDefinitions(t *testing.T) {
	m := func(def string) string { return `"properties":{"m":{"$ref":"#/$defs/M"}},"$defs":{"M":` + def + `}` }
	maybe := func(def string) string {
		return `"properties":{"m":{"anyOf":[{"$ref":"#/$defs/M"},{"type":"null"}],"default":null}},"$defs":{"M":` + def + `}`
	}
	s := func(def string) string { return `"properties":{"s":` + def + `}` }
	deep := func(n int, def string) string {
		return strings.Repeat(`"properties":{"d":{"type":"object",`, n-1) + `"properties":{"d":` + def + `}` + strings.Repeat(`}}`, n-1)
	}
	base := `{"type":"object","properties":{"a":{"type":"string"},"b":{"type":"integer"}},"required":["a"]}`
	for name, c := range map[string]struct {
		before, after string
		want          []string // kind and part of the text
	}{
		"optional model, same":         {maybe(base), maybe(base), nil},
		"model becomes optional":       {m(base), maybe(base), nil},
		"model in allOf":               {m(base), `"properties":{"m":{"allOf":[{"$ref":"#/$defs/M"}],"title":"M"}},"$defs":{"M":` + base + `}`, nil},
		"optional becomes needed":      {maybe(base), m(base), []string{`breaking "m" was object or null and is object now`}},
		"optional model, new required": {maybe(base), maybe(strings.Replace(base, `["a"]`, `["a","b"]`, 1)), []string{`breaking the input "m.b" is required now`}},
		"optional model, type":         {maybe(base), maybe(strings.Replace(base, `"integer"`, `"boolean"`, 1)), []string{`breaking "m.b" was integer and is boolean now`}},
		"optional model, field gone":   {maybe(base), maybe(`{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`), []string{`breaking the input "m.b" is gone`}},
		"optional value gone":          {s(`{"anyOf":[{"enum":["a","b"],"type":"string"},{"type":"null"}]}`), s(`{"anyOf":[{"const":"a","type":"string"},{"type":"null"}]}`), []string{`breaking "s" does not take "b" any more`}},
		"values become choices":        {s(`{"enum":["a","b"]}`), s(`{"oneOf":[{"const":"a"}]}`), []string{`breaking "s" does not take "b" any more`}},
		"values get a type":            {s(`{"enum":["a","b"]}`), s(`{"enum":["a","b"],"type":"string"}`), nil},
		"values get a length":          {s(`{"enum":["a","b"]}`), s(`{"enum":["a","b"],"maxLength":5}`), nil},
		"optional list":                {s(`{"anyOf":[{"type":"array","items":{"type":"string"}},{"type":"null"}]}`), s(`{"anyOf":[{"type":"array","items":{"type":"integer"}},{"type":"null"}]}`), []string{`breaking "s[]" was string and is integer now`}},
		"optional limit":               {s(`{"anyOf":[{"type":"integer","maximum":9},{"type":"null"}]}`), s(`{"anyOf":[{"type":"integer","maximum":5},{"type":"null"}]}`), []string{`breaking maximum of "s" was 9 and is 5 now`}},
		"choices in another order":     {s(`{"anyOf":[{"type":"object","properties":{"x":{}}},{"type":"object","properties":{"y":{}}}]}`), s(`{"anyOf":[{"type":"object","properties":{"y":{}}},{"type":"object","properties":{"x":{}}}]}`), nil},
		"one choice gone":              {s(`{"anyOf":[{"type":"object","properties":{"x":{}}},{"type":"object","properties":{"y":{}}}]}`), s(`{"anyOf":[{"type":"object","properties":{"y":{}}}]}`), []string{`breaking the input "s.x" is gone`, `harmless new optional input "s.y"`}},
		"one of two is needed":         {`"properties":{"a":{},"b":{}}`, `"properties":{"a":{},"b":{}},"anyOf":[{"required":["a"]},{"required":["b"]}]`, []string{`breaking the input "a" is required now`}},
		"needed by allOf":              {`"properties":{"a":{}}`, `"properties":{"a":{}},"allOf":[{"required":["a"]}]`, []string{`breaking the input "a" is required now`}},
		"needed without a definition":  {`"properties":{}`, `"properties":{},"required":["a"]`, []string{`breaking new required input "a"`}},
		"needed with another":          {`"properties":{"a":{},"b":{}}`, `"properties":{"a":{},"b":{}},"dependentRequired":{"a":["b"]}`, []string{`breaking the input "b" is required now when "a" is there`}},
		"switched off":                 {s(`{"type":"string"}`), s(`false`), []string{`breaking the input "s" is gone`}},
		"list gets a type":             {s(`{"type":"array"}`), s(`{"type":"array","items":{"type":"string"}}`), []string{`breaking "s[]" was any type and is string now`}},
		"values of a map":              {s(`{"type":"object","additionalProperties":{"type":"string"}}`), s(`{"type":"object","additionalProperties":{"type":"integer"}}`), []string{`breaking "s.*" was string and is integer now`}},
		"no map any more":              {s(`{"type":"object","additionalProperties":{"type":"string"}}`), s(`{"type":"object","additionalProperties":false}`), []string{`breaking "s" takes no names of your own any more`}},
		"unknown names refused":        {s(`{"type":"object"}`), s(`{"type":"object","additionalProperties":false}`), []string{`look "s" takes no unknown names any more`}},
		"unknown names were refused":   {s(`{"type":"object","additionalProperties":false}`), s(`{"type":"object","additionalProperties":false,"title":"S"}`), nil},
		"limit beside a reference":     {`"properties":{"s":{"$ref":"#/$defs/S"}},"$defs":{"S":{"type":"string"}}`, `"properties":{"s":{"$ref":"#/$defs/S","maxLength":3}},"$defs":{"S":{"type":"string"}}`, []string{`breaking "s" has a new maxLength of 3`}},
		"limit beside the second one":  {`"properties":{"r":{"$ref":"#/$defs/S"},"s":{"$ref":"#/$defs/S"}},"$defs":{"S":{"type":"string"}}`, `"properties":{"r":{"$ref":"#/$defs/S"},"s":{"$ref":"#/$defs/S","maxLength":3}},"$defs":{"S":{"type":"string"}}`, []string{`breaking "s" has a new maxLength of 3`}},
		"same maximum, other word":     {s(`{"type":"integer","maximum":50}`), s(`{"type":"integer","exclusiveMaximum":51}`), nil},
		"same minimum, other word":     {s(`{"type":"integer","minimum":1}`), s(`{"type":"integer","exclusiveMinimum":0}`), nil},
		"smaller maximum, other word":  {s(`{"type":"integer","maximum":50}`), s(`{"type":"integer","exclusiveMaximum":50}`), []string{`breaking "s" had the maximum 50 and has the exclusiveMaximum 50 now`}},
		"new pattern":                  {s(`{"type":"string"}`), s(`{"type":"string","pattern":"^a"}`), []string{`breaking "s" has a new pattern: ^a`}},
		"other pattern":                {s(`{"type":"string","pattern":"^b"}`), s(`{"type":"string","pattern":"^a"}`), []string{`look "s" has another pattern: ^a`}},
		"new format":                   {s(`{"type":"string"}`), s(`{"type":"string","format":"date"}`), []string{`look "s" has another format: date`}},
		"new multiple":                 {s(`{"type":"integer"}`), s(`{"type":"integer","multipleOf":5}`), []string{`breaking "s" has to be a multiple of 5 now`}},
		"multiple of one":              {s(`{"type":"integer"}`), s(`{"type":"integer","multipleOf":1}`), nil},
		"values above a new maximum":   {s(`{"enum":[1,50,100]}`), s(`{"type":"integer","maximum":50}`), []string{`breaking "s" does not take 100 any more`}},
		"values inside all limits":     {s(`{"enum":[10,50]}`), s(`{"type":"integer","maximum":50,"minimum":1,"multipleOf":5}`), nil},
		"values no multiple":           {s(`{"enum":[10,12]}`), s(`{"type":"integer","multipleOf":5}`), []string{`breaking "s" does not take 12 any more`}},
		"values longer than allowed":   {s(`{"enum":["a","žlté"]}`), s(`{"type":"string","maxLength":4}`), nil},
		"values shorter than allowed":  {s(`{"enum":["a","bcd"]}`), s(`{"type":"string","minLength":2}`), []string{`breaking "s" does not take "a" any more`}},
		"values against a pattern":     {s(`{"enum":["a1","b"]}`), s(`{"type":"string","pattern":"^[a-z][0-9]$"}`), []string{`breaking "s" does not take "b" any more`}},
		"values, unreadable pattern":   {s(`{"enum":["a","b"]}`), s(`{"type":"string","pattern":"^(?!x)"}`), []string{`look "s" has another pattern: ^(?!x)`}},
		"two choices with one value": {s(`{"anyOf":[{"properties":{"format":{"const":"json"},"query":{}}},{"properties":{"format":{"const":"json"},"id":{}}}]}`),
			s(`{"anyOf":[{"properties":{"format":{"enum":["json","csv"]},"query":{}}},{"properties":{"format":{"const":"json"},"id":{}}}]}`), nil},
		"tag beside a shared value": {s(`{"anyOf":[{"properties":{"v":{"const":1},"kind":{"const":"a"},"x":{}}},{"properties":{"v":{"const":1},"kind":{"const":"b"},"y":{}}}]}`),
			s(`{"anyOf":[{"properties":{"v":{"const":1},"kind":{"const":"b"},"x":{}}},{"properties":{"v":{"const":1},"kind":{"const":"a"},"x":{},"z":{}}}]}`), []string{`harmless new optional input "s.z"`, `breaking the input "s.y" is gone`, `harmless new optional input "s.x"`}},
		"two values, two choices": {s(`{"anyOf":[{"properties":{"v":{"const":1},"z":{"const":"a"},"x":{}}},{"properties":{"v":{"const":2},"z":{"const":"b"}}}]}`),
			s(`{"anyOf":[{"properties":{"v":{"const":1},"z":{"const":"c"}}},{"properties":{"v":{"enum":[1,2]},"z":{"const":"a"},"x":{}}},{"properties":{"v":{"const":2},"z":{"const":"b"}}}]}`), nil},
		"input called default":           {`"properties":{"default":{},"a":{},"b":{}},"dependentRequired":{"default":["a"]}`, `"properties":{"default":{},"a":{},"b":{}},"dependentRequired":{"default":["a","b"]}`, []string{`breaking the input "b" is required now when "default" is there`}},
		"input called title":             {`"properties":{"title":{"type":"string"},"description":{"type":"string"}}`, `"properties":{"title":{"type":"integer"},"description":{"type":"string"}}`, []string{`breaking "title" was string and is integer now`}},
		"values written otherwise":       {s(`{"enum":[1.0,20,3e1]}`), s(`{"enum":[1,2e1,30],"type":"integer"}`), nil},
		"value inside a wider pattern":   {s(`{"enum":["a"]}`), s(`{"type":"string","pattern":"^\\p{L}{1,3}$"}`), nil},
		"values of another type":         {s(`{"enum":["a","b"]}`), s(`{"type":"integer","maximum":5}`), []string{`breaking "s" was string and is integer now`}},
		"values beside another type":     {s(`{"anyOf":[{"enum":["a","b"]},{"type":"integer"}]}`), s(`{"anyOf":[{"enum":["a"]},{"type":"integer"}]}`), []string{`breaking "s" does not take "b" any more`}},
		"values become a short text":     {s(`{"anyOf":[{"enum":["a","b"]},{"type":"integer"}]}`), s(`{"anyOf":[{"type":"string","maxLength":5},{"type":"integer"}]}`), nil},
		"text becomes values":            {s(`{"type":"string"}`), s(`{"enum":["a"]}`), []string{`breaking "s" takes only "a" now`}},
		"text becomes values, one type":  {s(`{"type":["string","integer"]}`), s(`{"anyOf":[{"type":"string","enum":["a"]},{"type":"integer"}]}`), []string{`breaking "s" takes only "a" as string now`}},
		"text beside another type":       {s(`{"anyOf":[{"type":"string"},{"type":"integer"}]}`), s(`{"anyOf":[{"type":"string","enum":["a"]},{"type":"integer"}]}`), []string{`breaking "s" takes only "a" as string now`}},
		"reference into choices":         {`"properties":{"a":{"anyOf":[{"type":"string","maxLength":9},{"type":"null"}]},"s":{"$ref":"#/properties/a/anyOf/0"}}`, `"properties":{"a":{"anyOf":[{"type":"string","maxLength":9},{"type":"null"}]},"s":{"type":"string","maxLength":5}}`, []string{`breaking maxLength of "s" was 9 and is 5 now`}},
		"new reference into choices":     {`"properties":{"a":{"anyOf":[{"type":"string"},{"type":"null"}]},"s":{"type":"integer"}}`, `"properties":{"a":{"anyOf":[{"type":"string"},{"type":"null"}]},"s":{"$ref":"#/properties/a/anyOf/0"}}`, []string{`breaking "s" was integer and is string now`}},
		"escaped reference":              {`"properties":{"s":{"$ref":"#/%24defs/a~1b%20~0c"}},"$defs":{"a/b ~c":{"type":"string"}}`, `"properties":{"s":{"$ref":"#/%24defs/a~1b%20~0c"}},"$defs":{"a/b ~c":{"type":"integer"}}`, []string{`breaking "s" was string and is integer now`}},
		"reference outside of a list":    {`"properties":{"a":{"anyOf":[{"type":"string"}]},"s":{"$ref":"#/properties/a/anyOf/7"}}`, `"properties":{"a":{"anyOf":[{"type":"string"}]},"s":{"$ref":"#/properties/a/anyOf/-1"}}`, nil},
		"deep inside":                    {deep(20, `{"type":"string"}`), deep(20, `{"type":"integer"}`), []string{`breaking "` + strings.TrimSuffix(strings.Repeat("d.", 20), ".") + `" was string and is integer now`}},
		"nothing twice":                  {s(`{"type":"array"}`), s(`{"type":"array","uniqueItems":true}`), []string{`breaking "s" takes nothing twice any more`}},
		"new maxProperties, no minItems": {s(`{"type":"object"}`), s(`{"type":"object","maxProperties":2,"minProperties":0}`), []string{`breaking "s" has a new maxProperties of 2`}},
	} {
		var got []string
		for _, x := range Compare(t.Context(), snap(t, "1.0.0", tool(c.before)), snap(t, "2.0.0", tool(c.after))).Changes {
			if x.Code != "tokens_up" {
				got = append(got, string(x.Kind)+" "+x.Text)
			}
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("%s: %q, want %q", name, got, c.want)
		}
	}
	out := func(def string) Snapshot {
		return snap(t, "1.0.0", `[{"name":"a","description":"twenty letters and more, twenty letters and more, twenty letters and more, twenty letters","outputSchema":{"type":"object",`+def+`}}]`)
	}
	for name, c := range map[string]struct{ before, after, want string }{
		"field in an optional model": {maybe(base), maybe(`{"type":"object","properties":{"a":{"type":"string"}},"required":["a"]}`), `breaking the field "m.b" is gone`},
		"field may be missing":       {m(base), m(strings.Replace(base, `["a"]`, `[]`, 1)), `look the field "m.a" may be missing now`},
		"one form less":              {s(`{"anyOf":[{"type":"string"},{"type":"integer"}]}`), s(`{"type":"string"}`), ""},
	} {
		got := ""
		for _, x := range Compare(t.Context(), out(c.before), out(c.after)).Changes {
			got += string(x.Kind) + " " + x.Text
		}
		if got != c.want {
			t.Errorf("answer, %s: %q, want %q", name, got, c.want)
		}
	}
}

// Large definitions are compared as far as that takes seconds, and the result names what is left. A stop counts at once.
func TestLargeDefinitions(t *testing.T) {
	forms := func(from, to int, more string) Snapshot {
		var out []string
		for i := from; i < to; i++ {
			out = append(out, fmt.Sprintf(`{"type":"object","properties":{"p%d":{"type":"string"}}}`, i))
		}
		s, err := Read([]byte(`[{"name":"a","inputSchema":{"type":"object","properties":{"s":{` + more + `"anyOf":[` + strings.Join(out, ",") + `]}}}}]`))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	const most = 6000
	stopped, stop := context.WithCancel(t.Context())
	stop()
	for name, c := range map[string]struct {
		ctx           context.Context
		before, after Snapshot
		partly        bool
	}{
		"only the text beside them": {t.Context(), forms(0, most, ""), forms(0, most, `"description":"new",`), false},
		"one more":                  {t.Context(), forms(0, most, ""), forms(0, most+1, ""), false},
		"some others":               {t.Context(), forms(0, 300, ""), forms(30, 330, ""), false},
		"all others":                {t.Context(), forms(0, most, ""), forms(most, 2*most, ""), true},
		"stopped":                   {stopped, forms(0, most, ""), forms(most, 2*most, ""), true},
	} {
		start := time.Now()
		r := Compare(c.ctx, c.before, c.after)
		if slices.Equal(r.Partly, []string{"a"}) != c.partly {
			t.Errorf("%s: %v", name, r.Partly)
		}
		if took := time.Since(start); took > 30*time.Second || c.ctx == stopped && len(r.Changes) > 0 {
			t.Errorf("%s took %s: %+v", name, took, r.Changes)
		}
	}
}

// References that lead in circles of different lengths never meet again.
func TestCirclesThatNeverMeet(t *testing.T) {
	const node = `"$defs":{"n":{"type":"array","items":{"type":"array","items":{"$ref":"#/$defs/n"}}}}`
	r := Compare(t.Context(), snap(t, "1", tool(`"properties":{"s":{"$ref":"#/$defs/n"}},`+node)), snap(t, "1", tool(`"properties":{"s":{"type":"array","items":{"$ref":"#/$defs/n"}}},`+node)))
	if !slices.Equal(r.Partly, []string{"run"}) {
		t.Errorf("%+v", r)
	}
}

// A union whose forms hold the union again is common for blocks of a page. Each form belongs to the one of the same name.
func TestUnionsInsideThemselves(t *testing.T) {
	const forms = 12
	union := func(named bool, values, about string) string {
		var list, defs []string
		for i := range forms {
			def := fmt.Sprintf(`{"type":"object","description":"%s","properties":{"type":{"const":"t%d"},"note":{"type":"string","description":"%s"},"left":{"$ref":"#/$defs/block"},"right":{"type":"array","items":{"$ref":"#/$defs/block"}}`, about, i, about)
			if i == forms-1 {
				def += `,"level":{"enum":[` + values + `]}`
			}
			def += `},"required":["type"]}`
			if named {
				defs = append(defs, fmt.Sprintf(`"t%d":%s`, i, def))
				def = fmt.Sprintf(`{"$ref":"#/$defs/t%d"}`, i)
			}
			list = append(list, def)
		}
		return tool(`"properties":{"block":{"$ref":"#/$defs/block"}},"$defs":{` + strings.Join(append(defs, `"block":{"anyOf":[`+strings.Join(list, ",")+`]}`), ",") + `}`)
	}
	for _, named := range []bool{true, false} {
		before := snap(t, "1.0.0", union(named, `"a","b"`, "one"))
		for name, c := range map[string]struct{ values, about, want string }{
			"other descriptions": {`"a","b"`, "two", ""},
			"a value less":       {`"a"`, "one", `does not take "b" any more`},
			"both":               {`"a"`, "two", `does not take "b" any more`},
		} {
			begin := time.Now()
			r := Compare(t.Context(), before, snap(t, "2.0.0", union(named, c.values, c.about)))
			got := ""
			for _, x := range r.Changes {
				if x.Kind == Breaking {
					got += x.Text
				}
			}
			if (c.want == "") != (got == "") || !strings.Contains(got, c.want) || r.Partly != nil {
				t.Errorf("named %v, %s: %q, partly %v, %s", named, name, got, r.Partly, time.Since(begin))
			}
		}
	}
}

// Definitions made by chance, which hold each other in every way: with other descriptions they are still the same.
func TestTheSameWithOtherDescriptions(t *testing.T) {
	var gen func(r *rand.Rand, deep, defs int, about string) string
	gen = func(r *rand.Rand, deep, defs int, about string) string {
		several := func(most int, one func(i int) string) string {
			var out []string
			for i := range 1 + r.IntN(most) {
				out = append(out, one(i)+gen(r, deep-1, defs, about))
			}
			return strings.Join(out, ",")
		}
		begin := `{"description":"` + about + `",`
		switch n := r.IntN(9); {
		case n == 0:
			return begin + fmt.Sprintf(`"type":"string","maxLength":%d}`, 1+r.IntN(4))
		case n == 1:
			return begin + `"enum":["a","b"]}`
		case n == 2:
			return begin + `"type":["integer","null"],"minimum":1}`
		case n == 3 || deep <= 0:
			return begin + fmt.Sprintf(`"$ref":"#/$defs/d%d"}`, r.IntN(defs))
		case n == 4:
			return begin + `"type":"array","items":` + gen(r, deep-1, defs, about) + `}`
		case n < 7:
			return begin + `"anyOf":[` + several(5, func(int) string { return "" }) + `]}`
		}
		return begin + `"type":"object","required":["p0"],"properties":{` + several(4, func(i int) string { return fmt.Sprintf(`"p%d":`, i) }) + `}}`
	}
	for seed := range uint64(500) {
		list := func(about string) Snapshot {
			r := rand.New(rand.NewPCG(seed, 1))
			defs := 1 + r.IntN(5)
			var all []string
			for i := range defs {
				all = append(all, fmt.Sprintf(`"d%d":%s`, i, gen(r, 3, defs, about)))
			}
			schema := `{"type":"object","properties":{"s":` + gen(r, 3, defs, about) + `},"$defs":{` + strings.Join(all, ",") + `}}`
			return snap(t, "1.0.0", `[{"name":"a","inputSchema":`+schema+`,"outputSchema":`+schema+`}]`)
		}
		if r := Compare(t.Context(), list("one"), list("two")); len(r.Changes) > 0 || r.Partly != nil {
			t.Errorf("%d: %+v", seed, r)
		}
	}
}
