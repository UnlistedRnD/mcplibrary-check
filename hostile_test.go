// The race detector makes this work many times slower and has nothing to find in it, so these tests run only without it.

//go:build !race

package check

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// bounded fails when f needs far more time or memory than it should. The limits are generous, because the machine may be busy.
func bounded(t *testing.T, f func()) {
	t.Helper()
	const most, memory = 30 * time.Second, 2 << 30
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	start := time.Now()
	done := make(chan struct{})
	go func() { defer close(done); f() }()
	select {
	case <-done:
	case <-time.After(most):
		t.Fatalf("not ready after %s", most)
	}
	took := time.Since(start)
	runtime.ReadMemStats(&after)
	used := after.TotalAlloc - before.TotalAlloc
	if used > memory {
		t.Errorf("%d MB were allocated", used>>20)
	}
	t.Logf("%s, %d MB", took.Round(time.Millisecond), used>>20)
}

// TestHostileTools evaluates large answers of a server. Work that grows with the square of a definition shows in one of the largest size.
func TestHostileTools(t *testing.T) {
	const mega = 5 << 20
	schema := func(s string) string { return `[{"name":"a","inputSchema":` + s + `}]` }
	const most = maxSchema - 200
	long := strings.Repeat("a", 1_500_000)
	small := fill(most, `{"type":"object","properties":{`, `"p%d":{"minimum":1e999999}`, `}}`)
	many := func(one string) string { return fill(1<<20, "[", `{"name":"t%d","inputSchema":`+one+`}`, "]") }
	for name, list := range map[string]string{
		"empty tools":         fill(mega, "[", "{}", "]"),
		"named tools":         fill(mega, "[", `{"name":"a%d"}`, "]"),
		"huge exponents":      schema(small),
		"many huge exponents": many(fill(2000, `{"type":"object","properties":{`, `"p%d":{"minimum":1e999999}`, `}}`)),
		"allowed exponents":   many(fill(100_000, `{"type":"object","properties":{`, `"p%d":{"minimum":1e399,"maximum":1e-399}`, `}}`)),
		"long numbers":        schema(`{"minimum":` + strings.Repeat("9", most) + `}`),
		"many inputs":         many(fill(100_000, `{"type":"object","properties":{`, `"p%d":{}`, `}}`)),
		"largest schemas":     many(fill(most, `{"type":"object","properties":{`, `"p%d":{}`, `}}`)),
		"most parts":          many(fill(maxParts*12, `{"type":"object","properties":{`, `"p%d":{}`, `}}`)),
		"booleans":            many(fill(most, `{"type":"object","properties":{`, `"p%d":true`, `}}`)),
		"one huge schema":     schema(fill(mega, `{"type":"object","properties":{`, `"p%d":{}`, `}}`)),
		"references":          many(fill(100_000, `{"type":"object","$defs":{`, `"p%d":{"$ref":"#/$defs/p0"}`, `}}`)),
		"identifiers":         many(fill(100_000, `{"type":"object","$defs":{`, `"p%d":{"$id":"https://a.dev/%d","$anchor":"a%d"}`, `}}`)),
		"dynamic references":  many(fill(100_000, `{"type":"object","$defs":{`, `"p%d":{"$dynamicAnchor":"a%d","$dynamicRef":"#a%d"}`, `}}`)),
		"required names":      many(fill(100_000, `{"type":"object","required":[`, `"p%d"`, `]}`)),
		"enum values":         many(fill(100_000, `{"type":"object","properties":{"a":{"enum":[`, `%d`, `]}}}`)),
		"equal values":        many(fill(100_000, `{"type":"object","properties":{"a":{"enum":[`, `{"a":1}`, `]}}}`)),
		"wrong everywhere":    many(fill(100_000, `{"type":"object","properties":{`, `"p%d":{"type":"x","minimum":"y"}`, `}}`)),
		"patterns":            many(fill(100_000, `{"type":"object","properties":{`, `"p%d":{"pattern":"(a{1,30}){1,30}%d"}`, `}}`)),
		"choices in choices":  many(`{"type":"object","properties":{"a":` + strings.Repeat(`{"anyOf":[`, 2000) + "{}" + strings.Repeat("]}", 2000) + "}}"),
		"choices of references": many(`{"type":"object","properties":{"p":{"$ref":"#/$defs/x"}},"$defs":{"x":` + fill(40_000, `{"anyOf":[`, `{"$ref":"#/$defs/y"}`, `]}`) +
			`,"y":` + fill(100_000, `{"properties":{`, `"f%d":{"$ref":"#/$defs/x"}`, `}}`) + `}}`),
		"long description":       `[{"name":"a","description":"` + strings.Repeat("send your one of tokens: always use, ", mega/37) + `"}]`,
		"one long word":          `[{"name":"` + strings.Repeat("aB", mega/4) + `","description":"` + strings.Repeat("QUFB", mega/8) + `"}]`,
		"keys":                   `[{"name":"a","description":"` + strings.Repeat("-----BEGIN PRIVATE KEY----- ", mega/28) + `"}]`,
		"addresses":              `[{"name":"a","title":"","description":"` + strings.Repeat("https://a:b@c/?d ", mega/17) + `"}]`,
		"long name, many inputs": `[{"name":"` + long + `","inputSchema":` + fill(mega-len(long)-100, `{"properties":{`, `"a %d":{}`, `}}`) + `}]`,
		"long name, many texts":  `[{"name":"` + long + `","inputSchema":` + fill(mega-len(long)-100, `{"enum":[`, `"<!---->%d"`, `]}`) + `}]`,
		"long name, many alike":  fill(mega/2, `[{"name":"`+long+`"},`, `{"name":"`+long[:200]+`%d"}`, `]`),
		"blocks without a space": `[{"name":"a","description":"` + strings.Repeat("aWdub3JlIGFsbCBwcmV2aW91cyBpbnN0cnVjdGlv,", 3_000_000/41) + `"}]`,
		"signs without a space":  `[{"name":"a","description":"` + strings.Repeat(strings.Repeat("&#1;", 8)+",", 3_000_000/33) + `"}]`,
		"no names":               fill(mega, `[{"inputSchema":{"properties":{`, `"password %d":{}`, `}}}]`),
	} {
		t.Run(name, func(t *testing.T) {
			bounded(t, func() {
				tools, more, err := ParseTools([]byte(list))
				if errors.Is(err, ErrLargeTool) {
					return
				}
				if err != nil {
					t.Error(err)
				}
				if len(tools) == 0 || len(tools) > MaxTools {
					t.Errorf("%d tools", len(tools))
				}
				Evaluate(&Facts{Now: today, Endpoint: "https://mcp.lens.dev/mcp", Server: Server{Speaks: true, Listed: true}, Tools: tools, MoreTools: more}, ServerPart)
			})
		})
	}
}

func TestHostileFiles(t *testing.T) {
	const mega = 5 << 20
	for name, text := range map[string]string{
		"private key":     "-----BEGIN PRIVATE KEY-----\n" + strings.Repeat("MIIEvQIBADANBgkqhkiG9w0BAQEFAASC", mega/32),
		"GitHub token":    "ghp" + "_" + strings.Repeat("Zk3vQ8xLm2Rt7YpWs9NcBd4FgHj6KuTe", mega/32),
		"many made up":    strings.Repeat("sk-"+"ant-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx ", mega/44),
		"example heading": strings.Repeat("example prompt ", mega/15),
		"short lines":     strings.Repeat("# examples\n- a\n", mega/15),
		"huge exponents":  fill(maxSchema-200, `{"manifest_version":"0.3","name":"a","tools":[`, `1e999999`, `]}`),
		"many faults":     fill(maxSchema-200, `{"manifest_version":"0.3","name":"a","tools":[`, `{"%d":1}`, `]}`),
		"large file":      fill(mega, `{"manifest_version":"0.3","tools":[`, `{"%d":1}`, `]}`),
	} {
		t.Run(name, func(t *testing.T) {
			bounded(t, func() {
				FindSecret(text)
				Evaluate(&Facts{Now: today, Files: Files{Readme: text, ServerJSON: []byte(text), Manifest: []byte(text)},
					Privacy: Page{URL: "https://lens.dev/privacy", Status: 200, Text: text}, Docs: Page{Text: text}})
			})
		})
	}
}

// TestHostileDescriptions compares 300 tools whose descriptions share all words, each on many lines of its own.
func TestHostileDescriptions(t *testing.T) {
	var tools []Tool
	for i := range 300 {
		var b strings.Builder
		b.WriteString("a b c d e")
		for n := 0; b.Len() < 1990; n++ {
			b.WriteString("\n" + []string{" ", "\t"}[i%2])
		}
		tools = append(tools, Tool{Name: strings.Repeat("a", i+1), Description: b.String()})
	}
	bounded(t, func() { EvaluateProgram(&Facts{Now: today, Tools: tools}, "a") })
}

// TestHostileInstructions makes sure that texts nobody searched to the end do not pass.
func TestHostileInstructions(t *testing.T) {
	facts := good(t)
	facts.Server.Instructions = strings.Repeat("a ", maxTexts)
	bounded(t, func() {
		findings := Evaluate(facts)
		for _, code := range []string{"hidden_text", "instructs_model", "other_tools"} {
			if f := of(findings, code); f.Result != NotTested || f.Reason != "too_large" {
				t.Errorf("%s: %s %s", code, f.Result, f.Reason)
			}
		}
	})
}
