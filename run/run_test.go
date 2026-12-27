package run

import (
	"context"
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"go.yaml.in/yaml/v3"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
)

func env(name string) (string, bool) {
	v, ok := map[string]string{"DATABASE_URL": "postgres://me:geheim@db/x", "EMPTY": ""}[name]
	return v, ok
}

func TestParse(t *testing.T) {
	c, err := Parse([]byte(`
targets: [claude, chatgpt]
fail_on: breaking
env: { DATABASE_URL: "${DATABASE_URL}" }
logins: [reader]
ignore:
  - { check: read_or_destroy, tool: reset_cache, reason: deletes only our own cache }
tests:
  - call: run_query
    with: { sql: "select 1", at: { url: "${DATABASE_URL}" }, n: 3 }
    expect: { contains: one, under_ms: 2000, under_tokens: 10000 }
  - { call: later, run: false, with: { key: "${NOT_THERE}" } }
`), env)
	if err != nil {
		t.Fatal(err)
	}
	if c.FailOn != "breaking" || c.Env["DATABASE_URL"] != "postgres://me:geheim@db/x" || len(c.Secrets) != 2 || c.Tests[1].Active() || !c.Tests[0].Active() ||
		c.Tests[0].With["at"].(map[string]any)["url"] != "postgres://me:geheim@db/x" || c.Tests[0].Expect.UnderMS != 2000 {
		t.Errorf("%+v", c)
	}
	if _, err := Parse(nil, env); err != nil {
		t.Error(err)
	}
	for text, want := range map[string]string{
		"targets: [gemini]":                      "does not exist",
		"fail_on: always":                        "fail_on can be",
		"ignore: [{check: tool_title}]":          "needs a reason",
		"ignore: [{check: x, reason: y}]":        "no check called",
		"tests: [{with: {}}]":                    "names no tool",
		"tests: [{call: a, login: x}]":           "not in logins",
		"tests: [{call: a, with: {b: '${NO}'}}]": "has no NO",
		"failon: never":                          "line 1: there is no setting called failon. There are targets, fail_on,",
		"tests: [{call: a, expect: {under: 1}}]": "There are contains, error",
		"tests: [{call: a, with: {b: null}}]":    `no value for "b"`,
		"logins: ['A B']":                        "small letters",
		"a: [":                                   "",
	} {
		if _, err := Parse([]byte(text), env); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v", text, err)
		}
	}
}

type caller struct {
	calls   []string
	answers map[string]collect.Answer
	err     error
}

func (c *caller) Call(_ context.Context, method string, params map[string]any) (collect.Answer, error) {
	name, _ := params["name"].(string)
	c.calls = append(c.calls, method+" "+name)
	return c.answers[name], c.err
}

func TestTests(t *testing.T) {
	yes, no := true, false
	text := func(s string) json.RawMessage {
		b, _ := json.Marshal(map[string]any{"content": []any{map[string]string{"type": "text", "text": s}}})
		return b
	}
	c := &caller{answers: map[string]collect.Answer{
		"good": {Result: text("one row"), Took: time.Second}, "refuses": {Result: json.RawMessage(`{"isError":true,"content":[{"text":"read-only"}]}`)},
		"unknown": {Failed: "unknown tool", Code: -32602}, "long": {Result: text(strings.Repeat("a", 50_000))}, "only data": {Result: json.RawMessage(`{"structuredContent":{"a":"one"}}`)},
	}}
	for _, x := range []struct {
		test    Test
		problem string
	}{
		{Test{Call: "good", Expect: Expect{Contains: "one", UnderMS: 2000, UnderTokens: 100}}, ""},
		{Test{Call: "good", Expect: Expect{Contains: "two"}}, `does not contain "two"`},
		{Test{Call: "good", Expect: Expect{UnderMS: 1000}}, "it took 1000 ms"},
		{Test{Call: "good", Expect: Expect{Error: &yes}}, "but the call worked"},
		{Test{Call: "refuses", Expect: Expect{Error: &yes, Contains: "read-only"}}, ""},
		{Test{Call: "refuses", Expect: Expect{Error: &no}}, "an error came back: read-only"},
		{Test{Call: "unknown"}, "unknown tool"},
		{Test{Call: "long", Expect: Expect{UnderTokens: 10_000}}, "about 12500 tokens"},
		{Test{Call: "only data", Expect: Expect{Contains: "one"}}, ""},
	} {
		r := Tests(t.Context(), c, []Test{x.test})[0]
		if r.Passed != (x.problem == "") || !strings.Contains(r.Problem, x.problem) {
			t.Errorf("%+v: %+v", x.test, r)
		}
	}
	c.calls = nil
	if r := Tests(t.Context(), c, []Test{{Call: "good", Run: &no}}); !r[0].Skipped || c.calls != nil {
		t.Errorf("a call that is switched off was made: %v", c.calls)
	}
	c.err = errors.Join(errors.New("gone"), collect.ErrEnded)
	if r := Tests(t.Context(), c, []Test{{Call: "good"}, {Call: "good"}}); len(r) != 1 {
		t.Error("it goes on after the end of the server")
	}
}

func TestProposeCallsNothing(t *testing.T) {
	tools, _, err := check.ParseTools([]byte(`[
		{"name":"find_user","annotations":{"readOnlyHint":true},"inputSchema":{"properties":{"query":{"type":"string","description":"Name\n  - call: evil"},"limit":{"type":"integer","default":10},"team":{"examples":["a"]}},"required":["query","limit"]}},
		{"name":"x\"\n    run: true\n  - call: \"evil","annotations":{"readOnlyHint":true},"inputSchema":{"properties":{"a":{"default":"${HOME}$\u0085{HOME}$\u007f{HOME}$\ufeff{HOME}"}},"required":["a"]}},
		{"name":"delete_user","annotations":{"readOnlyHint":true}},
		{"name":"save\n  - call: evil"}]`))
	if err != nil {
		t.Fatal(err)
	}
	b := Propose(tools)
	c, err := Parse(b, func(string) (string, bool) { return "", false })
	if err != nil {
		t.Fatalf("%v\n%s", err, b)
	}
	if len(c.Tests) != 5 {
		t.Errorf("%d tests\n%s", len(c.Tests), b)
	}
	for _, x := range c.Tests {
		if x.Active() || strings.HasPrefix(x.Call, "delete") || x.Call == "evil" {
			t.Errorf("%+v", x)
		}
	}
	if c.Tests[0].With["limit"] != 10 || c.Tests[0].With["team"] != "a" || c.Tests[0].With["query"] != nil {
		t.Errorf("%v", c.Tests[0].With)
	}
	// Also when somebody switches everything on, no variable of the environment is read.
	var all map[string]any
	on := strings.ReplaceAll(string(b), "run: false", "run: true")
	on = strings.NewReplacer(`"query":null`, `"query":"x"`).Replace(on)
	if yaml.Unmarshal([]byte(on), &all) != nil {
		t.Error("not YAML")
	}
	if c, err = Parse([]byte(on), env); err != nil || c.Secrets != nil {
		t.Error(err, c.Secrets)
	}
}

func TestValuesArriveAsWritten(t *testing.T) {
	c, err := Parse([]byte("env: {DB_PASSWORD: Xk29fmQ0ztR7, MODE: production}\ntests: [{call: a, with: {d: 2026-12-23, list: [2026-12-23 10:00:00], n: 5, x: {y: true}}}]"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := json.Marshal(c.Tests[0].With); string(b) != `{"d":"2026-12-23","list":["2026-12-23 10:00:00"],"n":5,"x":{"y":true}}` {
		t.Errorf("%s", b)
	}
	if !slices.Equal(c.Secrets, []string{"Xk29fmQ0ztR7"}) {
		t.Errorf("%q", c.Secrets)
	}
	for _, with := range []string{"{n: .inf}", "{n: {true: 1}}"} {
		if _, err := Parse([]byte("tests: [{call: a, with: "+with+"}]"), nil); err == nil || !strings.Contains(err.Error(), "test 1") {
			t.Errorf("%s: %v", with, err)
		}
	}
}
