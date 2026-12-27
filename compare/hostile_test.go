// The race detector makes this work many times slower and has nothing to find in it, so this test runs only without it.

//go:build !race

package compare

import (
	"encoding/json"
	"fmt"
	"runtime"
	"strings"
	"testing"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// list writes n times one, in which %d is the number.
func list(n int, one string) string {
	out := make([]string, n)
	for i := range out {
		out[i] = strings.ReplaceAll(one, "%d", fmt.Sprint(i))
	}
	return strings.Join(out, ",")
}

// The lists beside the tools are as long as an answer may be: the arguments of a prompt, the rights, and the names of tools that all changed.
func TestHostileLists(t *testing.T) {
	prompts := func(name string) (out []check.Prompt) {
		if err := json.Unmarshal([]byte(`[{"name":"p","arguments":[`+list(70_000, `{"name":"`+name+`%d","required":true}`)+`]}]`), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}
	for name, make := range map[string]func(name string) Snapshot{
		"arguments": func(name string) Snapshot { return Snapshot{Format: 1, Prompts: prompts(name)} },
		"one prompt again and again": func(name string) Snapshot {
			var p []check.Prompt
			if err := json.Unmarshal([]byte(`[`+list(2000, `{"name":"p","description":"%d","arguments":[`+list(2000, `{"name":"`+name+`%d","required":true}`)+`]}`)+`]`), &p); err != nil {
				t.Fatal(err)
			}
			return Snapshot{Format: 1, Prompts: p}
		},
		"rights": func(name string) Snapshot {
			return Snapshot{Format: 1, Scopes: strings.Split(list(70_000, name+"%d"), ",")}
		},
		"names": func(name string) Snapshot {
			var s Snapshot
			if err := json.Unmarshal([]byte(`{"tools":[`+list(check.MaxTools, `{"name":"`+strings.Repeat("a", 100)+name+`%d","description":"`+name+`"}`)+`]}`), &s); err != nil {
				t.Fatal(err)
			}
			return s
		},
	} {
		begin := time.Now()
		if n := len(Compare(t.Context(), make("a"), make("b")).Changes); n > 70_000 {
			t.Errorf("%s: %d changes", name, n)
		}
		took := time.Since(begin)
		t.Log(name, took)
		if took > 15*time.Second { // a second or two on a laptop, but build machines are slow
			t.Errorf("%s: %s", name, took)
		}
	}
}

// A server is a stranger. Whatever stands in its definitions, up to 300 KB, a comparison takes little time and memory.
func TestHostileDefinitions(t *testing.T) {
	s := func(def string) string { return `"properties":{"s":` + def + `}` }
	nested := func(n int, before, inside, after string) string {
		return strings.Repeat(before, n) + inside + strings.Repeat(after, n)
	}
	const field = `"p%d":{"type":"string"}`
	const old, now = `{"type":"string"}`, `{"type":"integer"}`
	long := strings.Repeat("n", 100_000)
	block := func(forms int, value string) string {
		return `"properties":{"b":{"$ref":"#/$defs/b"}},"$defs":{"b":{"anyOf":[` +
			list(forms, `{"type":"object","properties":{"x%d":`+value+`,"left":{"$ref":"#/$defs/b"},"right":{"$ref":"#/$defs/b"}}}`) + `]}}`
	}
	for name, c := range map[string]struct {
		before, after string
		whole         bool // it has to be compared to the end
	}{
		"choices beside many inputs": {s(`{"type":"object","properties":{` + list(1500, field) + `},"anyOf":[` + list(1000, `{"required":["p%d"]}`) + `]}`),
			s(`{"type":"object","properties":{` + list(1501, field) + `},"anyOf":[` + list(1000, `{"required":["p%d"]}`) + `]}`), false},
		"choices with inputs beside inputs": {s(`{"properties":{` + list(4000, field) + `},"anyOf":[` + list(3000, `{"properties":{"q%d":{}}}`) + `]}`),
			s(`{"properties":{` + list(4001, field) + `},"anyOf":[` + list(3000, `{"properties":{"r%d":{}}}`) + `]}`), false},
		"many allOf": {s(`{"allOf":[` + list(7000, `{"properties":{"p%d":{"type":"string"}}}`) + `]}`),
			s(`{"allOf":[` + list(7000, `{"properties":{"p%d":{"type":"integer"}}}`) + `]}`), true},
		"many allOf, required":      {s(`{"allOf":[` + list(12_000, `{"required":["p%d"]}`) + `]}`), s(`{"allOf":[` + list(12_000, `{"required":["q%d"]}`) + `]}`), true},
		"allOf inside allOf":        {s(nested(20, `{"allOf":[{"properties":{"a":{}}},`, old, `]}`)), s(nested(20, `{"allOf":[{"properties":{"a":{}}},`, now, `]}`)), false},
		"values and a long pattern": {s(`{"enum":[` + list(2000, `"v%d"`) + `]}`), s(`{"type":"string","pattern":"` + strings.Repeat("(a|b)?", 1700) + `v"}`), false},
		"values and patterns":       {s(`{"enum":[` + list(2000, `"v%d"`) + `]}`), s(`{"anyOf":[` + list(2000, `{"type":"string","pattern":"^%d((a{10}){10}){10}$"}`) + `]}`), false},
		"values and classes":        {s(`{"enum":[` + list(2000, `"v%d"`) + `]}`), s(`{"type":"string","pattern":"` + strings.Repeat(`\\pL`, 10_000) + `"}`), false},
		"numbers and limits":        {s(`{"enum":[` + list(20_000, `%d`) + `]}`), s(`{"anyOf":[` + list(5000, `{"type":"integer","maximum":-%d}`) + `]}`), false},
		"values and values":         {s(`{"anyOf":[` + list(9000, `{"enum":["a%d"]}`) + `]}`), s(`{"anyOf":[` + list(9000, `{"enum":["b%d"]}`) + `]}`), false},
		"variants with a new input": {s(`{"anyOf":[` + list(2000, `{"type":"object","properties":{"kind":{"const":"k%d"},"a":{"type":"string"}},"required":["kind"]}`) + `]}`),
			s(`{"anyOf":[` + list(2000, `{"type":"object","properties":{"kind":{"const":"k%d"},"a":{"type":"string"},"b%d":{"type":"string"}},"required":["kind"]}`) + `]}`), true},
		"variants without a name": {s(`{"anyOf":[` + list(4000, `{"type":"object","properties":{"a%d":{"type":"string"}}}`) + `]}`),
			s(`{"anyOf":[` + list(4000, `{"type":"object","properties":{"b%d":{"type":"string"}}}`) + `]}`), false},
		"unions that hold themselves": {block(60, old), block(60, now), false},
		"choices inside choices":      {s(nested(20, `{"anyOf":[{"type":"null"},`, old, `]}`)), s(nested(20, `{"anyOf":[{"type":"null"},`, now, `]}`)), false},
		"references in a row": {s(`{"$ref":"#/$defs/d0"}`) + `,"$defs":{` + list(5000, `"d%d":{"$ref":"#/$defs/d%d0"}`) + `}`,
			s(`{"$ref":"#/$defs/d1"}`) + `,"$defs":{` + list(5000, `"d%d":{"$ref":"#/$defs/d%d1"}`) + `}`, false},
		"references side by side": {s(`{"anyOf":[`+list(6000, `{"$ref":"#/$defs/a","title":"%d"}`)+`]}`) + `,"$defs":{"a":{"properties":{` + list(300, field) + `}}}`,
			s(`{"allOf":[`+list(6000, `{"$ref":"#/$defs/a","title":"%d"}`)+`]}`) + `,"$defs":{"a":{"properties":{` + list(301, field) + `}}}`, false},
		"long references": {s(`{"anyOf":[` + list(20, `{"$ref":"#/`+strings.Repeat("a/", 6000)+`%d"}`) + `]}`), s(`{"anyOf":[` + list(20, `{"$ref":"#/`+strings.Repeat("b/", 6000)+`%d"}`) + `]}`), false},
		"long names": {s(`{"properties":{"` + long + `":{"properties":{` + list(6000, field) + `}}}}`),
			s(`{"properties":{"` + long + `":{"properties":{` + list(6000, `"p%d":{"type":"integer"}`) + `}}}}`), true},
		"long texts":     {s(`{"anyOf":[` + list(300, `{"properties":{"a%d":{"type":"string"}}}`) + `]}`), s(`{"anyOf":[` + list(300, `{"properties":{"a%d":{"type":"string","format":"`+strings.Repeat("f", 900)+`"}}}`) + `]}`), false},
		"many types":     {s(`{"type":[` + list(30_000, `"t%d"`) + `]}`), s(`{"type":[` + list(30_000, `"u%d"`) + `]}`), true},
		"deep":           {nested(15, `"properties":{"d":{`, s(`{"properties":{`+list(5000, field)+`}}`), `}}`), nested(15, `"properties":{"d":{`, s(`{"properties":{`+list(5001, field)+`}}`), `}}`), true},
		"depends on all": {`"dependentRequired":{` + list(8000, `"p%d":["a"]`) + `}`, `"dependentRequired":{` + list(8000, `"p%d":["b"]`) + `}`, true},
	} {
		for _, kind := range []string{"inputSchema", "outputSchema"} {
			before, after := snap(t, "1.0.0", strings.Replace(tool(c.before), "inputSchema", kind, 1)), snap(t, "1.0.0", strings.Replace(tool(c.after), "inputSchema", kind, 1))
			if n := len(c.before) + len(c.after); n > 620_000 || string(before.List()[0].Input)+string(before.List()[0].Output) == "" {
				t.Fatalf("%s: %d bytes, or not read", name, n)
			}
			var from, to runtime.MemStats
			runtime.ReadMemStats(&from)
			begin := time.Now()
			r := Compare(t.Context(), before, after)
			took := time.Since(begin)
			runtime.ReadMemStats(&to)
			used := (to.TotalAlloc - from.TotalAlloc) >> 20
			if took > 5*time.Second || used > 700 || c.whole && r.Partly != nil {
				t.Errorf("%s, %s: %s, %d MB, partly %v", name, kind, took, used, r.Partly)
			}
		}
	}
}
