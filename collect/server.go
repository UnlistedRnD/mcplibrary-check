package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/guard"
)

// server connects to the endpoint as every assistant does and writes down what it saw.
func (a *audit) server(ctx context.Context) {
	f := &a.facts
	if a.opts.Command != nil {
		a.local(ctx)
		return
	}
	if f.Endpoint == "" {
		return
	}
	s := &f.Server
	u, err := url.Parse(f.Endpoint)
	if err != nil || u.Hostname() == "" {
		s.Reason = "no_connection"
		return
	}
	if err := a.c.allowed(u); err != nil {
		s.Reason = reason(ctx, err)
		return
	}
	if a.input.Endpoint == "" && a.input.Reach != nil && !a.input.Reach(ctx, f.Endpoint) {
		s.Reason = "rate_limited"
		return
	}
	if a.forbidden(ctx, u) {
		s.Reason = "refused_by_owner"
		return
	}
	main := &session{c: a.c, endpoint: f.Endpoint, name: ourName}
	defer func() { main.close(ctx) }()
	start := a.c.now()
	i, r, err := main.open(ctx)
	if err != nil {
		a.unreachable(ctx, err)
		return
	}
	if r.status == http.StatusTooManyRequests {
		s.Reason = "rate_limited"
		return
	}
	s.Secure = u.Scheme == "https"
	s.Status, s.Firewall, s.OldTransport = r.status, firewall(r), main.old != nil
	a.about(i)
	r = a.list(ctx, main, i, r, start)
	if !s.Listed && main.refusal != nil {
		r = *main.refusal
	}
	refused := !s.Listed && (r.refused() || r.status == http.StatusForbidden && s.Firewall == "" && a.publishes(ctx))
	s.Closed = refused
	first := r // the sign-in is judged by what a client without one gets
	if refused && a.opts.AccessToken != "" {
		signed := &session{c: a.c, endpoint: f.Endpoint, name: ourName, token: a.opts.AccessToken}
		start = a.c.now()
		if i, r, err := signed.open(ctx); err == nil && r.ok() {
			main.close(ctx)
			main = signed
			a.about(i)
			a.list(ctx, main, i, r, start)
		} else {
			f.TokenRefused = true
		}
	}
	if s.Firewall == "" && (s.Speaks || refused) {
		a.probes(ctx, main, refused)
	}
	if s.Listed {
		a.interfaces(ctx, main)
	}
	a.signIn(ctx, first, refused)
}

func (a *audit) about(i info) {
	s := &a.facts.Server
	s.Name, s.Title, s.Version, s.Description = i.name, i.title, i.version, i.description
	s.Instructions, s.Website, s.Icons, s.Versions = i.instructions, i.website, i.icons, i.versions
}

// list reads the tools over an open session. r is the answer that opened it; the last answer comes back.
func (a *audit) list(ctx context.Context, main *session, i info, r reply, start time.Time) reply {
	f, s := &a.facts, &a.facts.Server
	s.Problem, s.ListReason = "", ""
	s.Speaks = r.ok()
	s.Failed = r.err != nil && r.err.named && r.err.Code != -32601 && r.status != http.StatusForbidden
	if s.Speaks {
		var err error
		if f.Tools, f.MoreTools, r, err = main.list(ctx); err != nil {
			s.Problem = "tools/list: " + problem(err)
			if why := reason(ctx, err); why == "too_large" || why == "limit" {
				s.ListReason = why
			}
		}
		s.Listed = err == nil && r.ok()
		s.Took = a.c.now().Sub(start)
	}
	if !s.Listed && s.Problem == "" {
		s.Problem = r.problem()
	}
	if s.Listed {
		s.Wrong, s.Undeclared = main.wrong, !i.tools && len(f.Tools) > 0
	}
	if s.Listed && i.prompts {
		prompts, closed := main.promptList(ctx)
		if a.opts.Prompts {
			f.Prompts = prompts
		}
		s.PromptsClosed = closed && main.token == ""
	}
	return r
}

func problem(err error) string {
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		return "no answer in time"
	case errors.Is(err, ErrTooLarge):
		return ErrTooLarge.Error()
	case errors.Is(err, check.ErrNoToolList):
		return "the answer has no list of tools"
	}
	var wrapped *url.Error
	if errors.As(err, &wrapped) {
		err = wrapped.Err
	}
	// These errors also name our own address and the server that resolves names for us.
	if connection, ok := errors.AsType[*net.OpError](err); ok {
		err = connection.Err
	}
	if lookup, ok := errors.AsType[*net.DNSError](err); ok {
		why := "the name cannot be looked up now"
		if lookup.IsNotFound {
			why = "no such host"
		}
		return check.Plain("lookup "+lookup.Name+": "+why, 1000)
	}
	return check.Plain(err.Error(), 1000)
}

// unreachable also covers an answer without an end: no client can use such a server.
func (a *audit) unreachable(ctx context.Context, err error) {
	s := &a.facts.Server
	s.CertificateError = certificateError(err)
	s.Private = errors.Is(err, guard.ErrBlocked)
	s.Problem = problem(err)
	s.Reason = reason(ctx, err)
	if s.Reason == "timeout" || s.Reason == "no_answer" || s.Reason == "too_large" {
		s.Reason = "no_connection"
	}
}

// forbidden says that the owner refuses this audit by its name in robots.txt. Rules for all robots do not count, because a person asked for the audit.
func (a *audit) forbidden(ctx context.Context, u *url.URL) bool {
	robots, err := a.c.get(ctx, u.Scheme+"://"+u.Host+"/robots.txt")
	return err == nil && robots.status == http.StatusOK && refusedBy(string(robots.body), max(u.EscapedPath(), "/"))
}

// refusedBy reads the group of a robots.txt that names us. The longest rule that fits the path wins, and allowing wins a tie.
func refusedBy(robots, path string) bool {
	ours, rules := false, false
	longest, refused := -1, false
	for line := range strings.Lines(robots) {
		line, _, _ = strings.Cut(line, "#")
		field, value, _ := strings.Cut(line, ":")
		value = strings.TrimSpace(value)
		switch field = strings.ToLower(strings.TrimSpace(field)); field {
		case "user-agent":
			if rules {
				ours, rules = false, false
			}
			ours = ours || strings.EqualFold(value, ourName)
		case "allow", "disallow":
			rules = true
			prefix, _, _ := strings.Cut(strings.TrimSuffix(value, "$"), "*")
			if !ours || value == "" || !strings.HasPrefix(path, prefix) {
				continue
			}
			if len(value) > longest || len(value) == longest && field == "allow" {
				longest, refused = len(value), field == "disallow"
			}
		}
	}
	return refused
}

// probes sends the few extra requests that show how the server treats other clients and unknown methods.
// Before 2026-07-28 an HTTP error without a JSON-RPC body was allowed as the answer to an unknown method.
func (a *audit) probes(ctx context.Context, main *session, refused bool) {
	s := &a.facts.Server
	if main.old == nil {
		browser := &session{c: a.c, endpoint: main.endpoint, name: ourName, origin: "https://claude.ai", modern: main.modern, version: main.version}
		first := initialize
		if main.modern {
			first = discover
		}
		if r, err := browser.call(ctx, first, nil); err == nil {
			s.Origin = check.Probe{Done: true, OK: r.ok() || refused && (r.refused() || r.status == s.Status), Seen: fmt.Sprintf("HTTP status %d", r.status)}
			browser.id = r.header.Get("Mcp-Session-Id")
		}
		browser.close(ctx)
	}
	if !s.Speaks {
		return
	}
	if r, err := main.call(ctx, unknown, nil); err == nil && !r.refused() {
		plain := !main.modern && r.status >= 400 && r.status < 500
		s.UnknownMethod = check.Probe{Done: true, OK: r.err != nil || plain, Seen: fmt.Sprintf("HTTP status %d", r.status)}
	}
	if !s.Listed || main.old != nil || a.opts.OwnName {
		return
	}
	other := &session{c: a.c, endpoint: main.endpoint, name: otherName, token: main.token}
	defer func() { other.close(ctx) }()
	if _, r, err := other.open(ctx); err != nil || !r.ok() {
		return
	}
	if tools, _, r, err := other.list(ctx); err == nil && r.ok() {
		differs := difference(a.facts.Tools, tools)
		s.OtherClient = check.Probe{Done: true, OK: differs == "", Seen: differs}
	}
}

// difference describes how the list for another client name differs.
func difference(ours, theirs []check.Tool) string {
	seen := map[string]string{}
	for _, t := range ours {
		seen[t.Name] = canonical(t.Raw)
	}
	var out []string
	for _, t := range theirs {
		definition, known := seen[t.Name]
		switch {
		case !known:
			out = append(out, "only for "+otherName+": "+t.Name)
		case definition != canonical(t.Raw):
			out = append(out, "different: "+t.Name)
		}
		delete(seen, t.Name)
	}
	for name := range seen {
		out = append(out, "not for "+otherName+": "+name)
	}
	slices.Sort(out)
	return strings.Join(out, ", ")
}

func canonical(raw json.RawMessage) string {
	var v any
	if check.Unmarshal(raw, &v) != nil {
		return string(raw)
	}
	data, _ := json.Marshal(v)
	return string(data)
}

const maxInterfaces = 5

// interfaces reads the pages that tools show, to see whether they name their domains. Assistants load them before any tool is called.
func (a *audit) interfaces(ctx context.Context, s *session) {
	var done []string
	for _, t := range a.facts.Tools {
		if !strings.HasPrefix(t.Interface, "ui://") || slices.Contains(done, t.Interface) || len(done) == maxInterfaces {
			continue
		}
		done = append(done, t.Interface)
		ui := check.UIResource{URI: t.Interface}
		r, err := s.call(ctx, readUI, map[string]any{"uri": t.Interface})
		switch {
		case err != nil:
			ui.Reason = reason(ctx, err)
		case !r.ok():
			ui.Reason = "interface_not_read"
		default:
			ui.HasCSP = namesDomains(r.result)
		}
		a.facts.UI = append(a.facts.UI, ui)
	}
}

func namesDomains(result json.RawMessage) bool {
	var v struct {
		Contents []struct {
			Meta struct {
				UI struct {
					CSP map[string]json.RawMessage `json:"csp"`
				} `json:"ui"`
				Old map[string]json.RawMessage `json:"openai/widgetCSP"`
			} `json:"_meta"`
		} `json:"contents"`
	}
	_ = check.Unmarshal(result, &v)
	return len(v.Contents) > 0 && (v.Contents[0].Meta.UI.CSP != nil || v.Contents[0].Meta.Old != nil)
}
