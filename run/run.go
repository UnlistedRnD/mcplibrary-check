package run

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
)

// Result is what came out of one test.
type Result struct {
	Name    string `json:"name"`
	Tool    string `json:"tool"`
	Passed  bool   `json:"passed"`
	Skipped bool   `json:"skipped,omitempty"`
	// Problem says what was different, as plain text. It may hold a part of the answer.
	Problem string `json:"problem,omitempty"`
	// Reason is the same without the words of the server.
	Reason string `json:"-"`
	MS     int64  `json:"ms"`
	Tokens int    `json:"tokens"`
	Chars  int    `json:"-"`
}

// Caller is an open connection to a server.
type Caller interface {
	Call(ctx context.Context, method string, params map[string]any) (collect.Answer, error)
}

const callTool = "tools/call"

// Tests makes the calls one after the other. It stops when the connection is gone.
func Tests(ctx context.Context, c Caller, tests []Test) []Result {
	var out []Result
	for _, t := range tests {
		r := Result{Name: check.Clean(t.Title(), 100), Tool: check.Clean(t.Call, 100)}
		if !t.Active() {
			r.Skipped = true
			out = append(out, r)
			continue
		}
		with := t.With
		if with == nil {
			with = map[string]any{}
		}
		a, err := c.Call(ctx, callTool, map[string]any{"name": t.Call, "arguments": with})
		if err != nil {
			r.Reason = "no answer"
			r.Problem = r.Reason + ": " + check.Clean(err.Error(), 300)
			out = append(out, r)
			if errors.Is(err, collect.ErrEnded) || ctx.Err() != nil {
				break
			}
			continue
		}
		text, failed := read(a)
		r.MS, r.Tokens, r.Chars = a.Took.Milliseconds(), check.Tokens(text), len([]rune(text))
		r.Problem, r.Reason = judge(t.Expect, r, text, failed)
		r.Passed = r.Problem == ""
		out = append(out, r)
	}
	return out
}

// Unable gives the results of tests that could not run. A test that is switched off stays switched off.
func Unable(tests []Test, why string) (out []Result) {
	for _, t := range tests {
		r := Result{Name: check.Clean(t.Title(), 100), Tool: check.Clean(t.Call, 100), Skipped: !t.Active()}
		if t.Active() {
			r.Problem = "it could not run: " + why
			r.Reason = r.Problem
		}
		out = append(out, r)
	}
	return out
}

// read returns the text a model gets, and whether the answer is an error.
func read(a collect.Answer) (text string, failed bool) {
	if a.Failed != "" || a.Code != 0 {
		return a.Failed, true
	}
	var v struct {
		Content []struct {
			Text     string `json:"text"`
			Resource struct {
				Text string `json:"text"`
			} `json:"resource"`
		} `json:"content"`
		Structured json.RawMessage `json:"structuredContent"`
		IsError    bool            `json:"isError"`
	}
	_ = check.Unmarshal(a.Result, &v)
	var parts []string
	for _, c := range v.Content {
		if s := c.Text + c.Resource.Text; s != "" {
			parts = append(parts, s)
		}
	}
	if parts == nil && v.Structured != nil {
		parts = append(parts, string(v.Structured))
	}
	return strings.Join(parts, "\n"), v.IsError
}

// judge says what was different, with the answer and without it.
func judge(e Expect, r Result, text string, failed bool) (problem, reason string) {
	wantsError := e.Error != nil && *e.Error
	switch {
	case failed && !wantsError:
		reason = "an error came back"
	case !failed && wantsError:
		reason = "an error was expected, but the call worked"
	case e.Contains != "" && !strings.Contains(text, e.Contains):
		reason = fmt.Sprintf("the answer does not contain %q", check.Clean(e.Contains, 100))
	case e.UnderMS > 0 && r.MS >= int64(e.UnderMS):
		reason = fmt.Sprintf("it took %d ms, the limit is %d", r.MS, e.UnderMS)
		return reason, reason
	case e.UnderTokens > 0 && r.Tokens >= e.UnderTokens:
		reason = fmt.Sprintf("the answer has about %d tokens, the limit is %d", r.Tokens, e.UnderTokens)
		return reason, reason
	default:
		return "", ""
	}
	return reason + ": " + check.Clean(text, 160), reason
}
