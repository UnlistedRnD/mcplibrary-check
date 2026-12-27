package connect

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
)

// Lister asks for the tools with a token as an assistant does, with the handshake of older servers.
type Lister func(ctx context.Context, token string) error

// Given tests a token that the person brought along. It may be old or mistyped, so a refusal says nothing about the server.
// f comes from a visit with this token.
func Given(ctx context.Context, web Sender, f *check.Facts, r *Report, token string) {
	t := test{web, f, r}
	if page, err := t.tools(ctx, token); err == nil && t.leads(page) {
		return
	}
	if f.TokenRefused {
		for i, a := range r.Assistants {
			if a.Works {
				r.Assistants[i].Works, r.Assistants[i].Reason = false, "token_not_accepted"
			}
		}
		return
	}
	r.SignedIn = true
	t.madeUp(ctx)
}

// leads notes that the endpoint leads to another host.
func (t test) leads(page collect.Page) bool {
	if page.Status < 300 || page.Status >= 400 {
		return false
	}
	to, err := url.Parse(page.Header.Get("Location"))
	at, _ := url.Parse(t.facts.Endpoint)
	if err != nil || at == nil || to.Host == "" || to.Host == at.Host {
		return false
	}
	t.stop(titles(), "redirect_drops_sign_in", at.Host+" leads to "+to.Host)
	return true
}

// madeUp shows a token that nobody ever gave out to a server that refuses a request without one.
func (t test) madeUp(ctx context.Context) {
	if page, err := t.listed(ctx, "mcplibrary-check-"+random()); err == nil && t.facts.Auth.Asked && page.Status == http.StatusOK && count(page) > 0 {
		t.report.fault("any_token_works", titles(), fmt.Sprintf("a made-up token gets %d tools", count(page)))
	}
}

// Token tests a token that the server just gave: whether the server takes it, and whether the tools come.
func Token(ctx context.Context, web Sender, f *check.Facts, r *Report, token string, list Lister) (works bool) {
	t := test{web, f, r}
	page, err := t.tools(ctx, token)
	r.SignedIn = true
	everybody := titles()
	switch {
	case err != nil:
		t.stop(everybody, "no_tools_signed_in", said(page, err))
	case t.leads(page):
	case page.Status == http.StatusUnauthorized || page.Status == http.StatusForbidden:
		t.stop(everybody, "token_refused", "resource: "+t.resource(), answerWith(page))
	default:
		if err := list(ctx, token); err != nil {
			t.stop(everybody, "no_tools_signed_in", err.Error())
			return false
		}
		t.madeUp(ctx)
		return true
	}
	return false
}

// After tests everything that needs the sign-in of a person. It ends with a renewal that a server takes for theft, so the login is used up.
func After(ctx context.Context, web Sender, f *check.Facts, r *Report, login *Login, list Lister) {
	t := test{web, f, r}
	if !Token(ctx, web, f, r, login.Token, list) {
		return
	}
	everybody := titles()
	if login.Refresh == "" {
		if login.Seconds > 0 { // a server may leave it out, and a token without an end needs none
			t.advise("renewal_refused", everybody, fmt.Sprintf("the server gave no refresh token, and its token ends after %d seconds", login.Seconds))
		}
		return
	}
	l := login
	defer func() { *login = *l }() // the newest token is the one to take back
	next, page, err := l.renew(ctx, web, nil)
	if err != nil || next == nil {
		t.stop(everybody, "renewal_refused", said(page, err))
		return
	}
	t.time("renewal", page.Took, 30, []string{"Claude", "Claude Code"})
	if page.Status != http.StatusOK {
		t.advise("renewal_refused", everybody, fmt.Sprintf("HTTP status %d with a new token. The standard asks for 200, and the official Python client takes nothing else here", page.Status))
	}
	first := l.Refresh
	if ok, page, err := t.accepts(ctx, next.Token); !ok {
		t.stop(everybody, "renewal_refused", "the renewed token is refused: "+said(page, err))
		return
	}
	l = next

	l = t.spellings(ctx, l)
	l = t.narrow(ctx, l)
	l = t.together(ctx, l)
	t.old(ctx, l, first)
}

// advise notes something that stops nobody.
func (t test) advise(code string, who []string, seen ...string) {
	t.report.fault(code, who, seen...)
	t.report.Faults[len(t.report.Faults)-1].Advice = true
}

func titles() []string {
	var out []string
	for _, p := range Profiles() {
		if p.Name != "strict" {
			out = append(out, p.Title)
		}
	}
	return out
}

// stop notes a fault that keeps assistants from working.
func (t test) stop(who []string, code string, seen ...string) {
	t.report.fault(code, who, seen...)
	for i, a := range t.report.Assistants {
		if a.Failed == "" && (slices.Contains(who, a.Title) || a.Name == "strict" && code != "sign_in_slow") {
			t.report.Assistants[i].Failed, t.report.Assistants[i].Works, t.report.Assistants[i].Reason = code, false, ""
		}
	}
}

func said(page collect.Page, err error) string {
	if errors.Is(err, context.DeadlineExceeded) {
		return "no answer in time"
	}
	if err != nil {
		return err.Error()
	}
	return answerWith(page)
}

func answerWith(page collect.Page) string {
	s := answer(page)
	if h := page.Header.Get("WWW-Authenticate"); h != "" {
		s += ", WWW-Authenticate: " + h
	}
	return s
}

// tools asks for the tool list with a token. Older servers want the handshake first, so an error about the session is no refusal.
func (t test) tools(ctx context.Context, token string) (collect.Page, error) {
	const version = "2026-07-28"
	body, _ := json.Marshal(map[string]any{"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": map[string]any{"_meta": map[string]any{
		"io.modelcontextprotocol/protocolVersion": version, "io.modelcontextprotocol/clientCapabilities": map[string]any{},
		"io.modelcontextprotocol/clientInfo": map[string]string{"name": "MCP Library Check", "version": "1"}}}})
	return t.web.Send(ctx, http.MethodPost, t.facts.Endpoint, http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json, text/event-stream"},
		"Mcp-Protocol-Version": {version}, "Mcp-Method": {"tools/list"}, "Authorization": {"Bearer " + token}}, body)
}

var spoken = regexp.MustCompile(`"protocolVersion"\s*:\s*"([0-9-]+)"`)

// listed asks for the tools as well, and with the handshake where the server gives no list without one. A refusal of the token comes back at once.
func (t test) listed(ctx context.Context, token string) (collect.Page, error) {
	page, err := t.tools(ctx, token)
	if err != nil || count(page) >= 0 || page.Status == http.StatusUnauthorized || page.Status == http.StatusForbidden {
		return page, err
	}
	header := http.Header{}
	send := func(method, message string) (collect.Page, error) {
		h := header.Clone()
		h.Set("Content-Type", "application/json")
		h.Set("Accept", "application/json, text/event-stream")
		h.Set("Authorization", "Bearer "+token)
		return t.web.Send(ctx, method, t.facts.Endpoint, h, []byte(message))
	}
	page, err = send(http.MethodPost, `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"MCP Library Check","version":"1"}}}`)
	version := spoken.FindSubmatch(page.Body)
	if err != nil || page.Status != http.StatusOK || version == nil {
		return page, err
	}
	header.Set("Mcp-Protocol-Version", string(version[1]))
	if id := page.Header.Get("Mcp-Session-Id"); id != "" {
		header.Set("Mcp-Session-Id", id)
		defer func() { _, _ = send(http.MethodDelete, "") }()
	}
	_, _ = send(http.MethodPost, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	return send(http.MethodPost, `{"jsonrpc":"2.0","id":2,"method":"tools/list"}`)
}

func (t test) accepts(ctx context.Context, token string) (bool, collect.Page, error) {
	page, err := t.tools(ctx, token)
	return err == nil && page.Status != http.StatusUnauthorized && page.Status != http.StatusForbidden && page.Status < 500, page, err
}

// spellings renews with the other ways in which a client may write the address, and tries each token.
func (t test) spellings(ctx context.Context, l *Login) *Login {
	seen := []string{l.Resource}
	for _, s := range []string{t.facts.Endpoint, strings.TrimSuffix(l.Resource, "/"), strings.TrimSuffix(l.Resource, "/") + "/"} {
		if slices.Contains(seen, s) {
			continue
		}
		seen = append(seen, s)
		next, _, err := l.renew(ctx, t.web, url.Values{"resource": {s}})
		if err != nil || next == nil {
			// Refusing another spelling at once is correct. The assistant sends the published one.
			continue
		}
		l = next
		ok, used, err := t.accepts(ctx, next.Token)
		if !ok {
			t.report.fault("token_refused", titles(), "the sign-in accepts the resource "+s, "the server refuses its token: "+said(used, err))
		}
	}
	return l
}

// narrow asks for one right less and looks whether the server says so.
func (t test) narrow(ctx context.Context, l *Login) *Login {
	var rights []string
	for _, s := range l.Scopes {
		if s != "offline_access" {
			rights = append(rights, s)
		}
	}
	if len(rights) < 2 {
		return l
	}
	full, err := t.listed(ctx, l.Token)
	if err != nil {
		return l
	}
	all := count(full)
	for _, one := range rights[:min(3, len(rights))] {
		scope := []string{one}
		if slices.Contains(l.Scopes, "offline_access") {
			scope = append(scope, "offline_access")
		}
		next, _, err := l.renew(ctx, t.web, url.Values{"scope": {strings.Join(scope, " ")}})
		if err != nil || next == nil {
			return l
		}
		narrow := next.Scopes
		next.Scopes = l.Scopes
		l = next
		if slices.Contains(narrow, rights[0]) && slices.Contains(narrow, rights[1]) {
			return l // the server does not give less, so there is nothing to see
		}
		page, err := t.listed(ctx, next.Token)
		if err != nil {
			return l
		}
		switch n := count(page); {
		case page.Status == http.StatusOK && n == 0 && all > 0:
			t.report.fault("right_not_named", titles(), "only "+one+": the tool list is empty and says nothing")
			return l
		case page.Status == http.StatusUnauthorized:
			t.report.fault("right_not_named", titles(), "only "+one+": "+answerWith(page)+", which sends the person back to the sign-in")
			return l
		case page.Status == http.StatusForbidden && !strings.Contains(page.Header.Get("WWW-Authenticate"), "scope="):
			t.report.fault("right_not_named", titles(), "only "+one+": "+answerWith(page))
			return l
		}
	}
	return l
}

// count returns the number of tools in an answer, or -1.
func count(page collect.Page) int {
	body := page.Body
	if i := bytes.Index(body, []byte("data:")); i >= 0 && !bytes.HasPrefix(bytes.TrimSpace(body), []byte("{")) {
		body = body[i:]
	}
	tools, _, err := check.ParseTools(body)
	if err != nil {
		return -1
	}
	return len(tools)
}

// together renews twice at the same moment, as two windows of an assistant do.
func (t test) together(ctx context.Context, l *Login) *Login {
	var wait sync.WaitGroup
	results := make([]*Login, 2)
	pages := make([]string, 2)
	for i := range results {
		wait.Go(func() {
			next, page, err := l.renew(ctx, t.web, nil)
			results[i], pages[i] = next, said(page, err)
		})
	}
	wait.Wait()
	who := []string{"Claude", "Claude Code"}
	switch {
	case results[0] == nil && results[1] == nil:
		t.stop(who, "refresh_parallel", "both renewals were refused: "+pages[0])
		return l
	case results[0] != nil && results[1] != nil:
		// Both must still work, otherwise one window is signed out a moment later.
		for _, r := range results {
			if ok, page, err := t.accepts(ctx, r.Token); !ok {
				t.stop(who, "refresh_parallel", "both renewals got a token, but one of them is refused: "+said(page, err))
				break
			}
		}
		results[0].second = results[1].Refresh
		return results[0]
	}
	winner, lost := results[0], pages[1]
	if winner == nil {
		winner, lost = results[1], pages[0]
	}
	second := "the second renewal: " + lost
	if ok, _, _ := t.accepts(ctx, winner.Token); !ok {
		t.stop(who, "refresh_parallel", second, "after that the first one is refused as well, so the user is signed out")
		return winner
	}
	next, _, err := winner.renew(ctx, t.web, nil)
	if err == nil && next == nil {
		t.stop(who, "refresh_parallel", second, "after that the first one cannot be renewed either, so the user is signed out")
		return winner
	}
	t.advise("refresh_parallel", who, second, "the first one goes on working")
	if next != nil {
		return next
	}
	return winner
}

// old uses a renewal token that is long gone, and one that never existed.
func (t test) old(ctx context.Context, l *Login, first string) {
	const unknown = "an unknown refresh token"
	for _, dead := range []struct{ name, token string }{{unknown, "mcplibrary-check-" + random()}, {"a used refresh token", first}} {
		gone := *l
		gone.Refresh = dead.token
		next, page, err := gone.renew(ctx, t.web, nil)
		if err == nil && next != nil {
			if dead.name == unknown {
				t.stop(titles(), "old_token_error", unknown+": the server gave a new token for it")
				return
			}
			continue // the server does not change its refresh tokens
		}
		var e struct {
			Error string `json:"error"`
		}
		_ = check.Unmarshal(page.Body, &e)
		if err != nil || page.Status >= 500 || e.Error != "invalid_grant" {
			t.stop([]string{"Claude", "Claude Code"}, "old_token_error", dead.name+": "+said(page, err))
			return
		}
	}
}
