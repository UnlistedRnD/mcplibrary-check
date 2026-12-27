package connect

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
	"github.com/UnlistedRnD/mcplibrary-check/rules/program"
)

// fake is a server with a sign-in. Each fault is one that real servers had.
type fake struct {
	*httptest.Server
	t     *testing.T
	fault string

	mu       sync.Mutex
	n        int
	tokens   map[string]token // by access token
	refresh  map[string]token
	used     map[string]string // refresh token to its successor
	dead     bool
	deleted  int
	revoked  []string
	newest   string
	clients  int
	register []map[string]any
	sessions map[string]bool // set for a server that wants a handshake first
	secret   string          // how a client has to show its secret, empty for a public client
}

type token struct{ resource, scope string }

func newFake(t *testing.T, fault string) *fake {
	f := &fake{t: t, tokens: map[string]token{}, refresh: map[string]token{}, used: map[string]string{}}
	var old bool
	if fault, old = strings.CutPrefix(fault, "session, "); old {
		f.sessions = map[string]bool{}
	}
	fault, f.secret, _ = strings.Cut(fault, "secret: ")
	f.fault = fault
	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", f.mcp)
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", func(w http.ResponseWriter, _ *http.Request) {
		reply(w, 200, map[string]any{"resource": f.URL + "/mcp", "authorization_servers": []string{f.URL}, "scopes_supported": []string{"read", "write"}})
	})
	mux.HandleFunc("/.well-known/oauth-authorization-server", func(w http.ResponseWriter, _ *http.Request) {
		methods := []string{"none"}
		switch f.secret {
		case "":
		case "not named, but only post offered":
			methods = append(methods, "client_secret_post")
		default:
			methods = append(methods, "client_secret_basic", "client_secret_post")
		}
		reply(w, 200, map[string]any{"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token",
			"registration_endpoint": f.URL + "/register", "revocation_endpoint": f.URL + "/revoke", "code_challenge_methods_supported": []string{"S256"},
			"token_endpoint_auth_methods_supported": methods, "scopes_supported": []string{"read", "write", "offline_access"}})
	})
	mux.HandleFunc("/register", f.registerClient)
	mux.HandleFunc("/clients/", func(_ http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodDelete && r.Header.Get("Authorization") == "Bearer manage" {
			f.deleted++
		}
	})
	mux.HandleFunc("/authorize", f.authorize)
	mux.HandleFunc("/token", f.token)
	mux.HandleFunc("/revoke", func(_ http.ResponseWriter, r *http.Request) {
		if f.knows(r) {
			f.revoked = append(f.revoked, r.FormValue("token"))
		}
	})
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	return f
}

const clientSecret = "s+/ %:ö" // it changes when it is written into a form

// knows says that the client shows its secret in the one way that it registered for (RFC 6749, section 2.3).
func (f *fake) knows(r *http.Request) bool {
	id, secret, basic := r.BasicAuth()
	id, _ = url.QueryUnescape(id)
	secret, _ = url.QueryUnescape(secret)
	switch f.secret {
	case "client_secret_basic", "not named":
		return basic && strings.HasPrefix(id, "client-") && secret == clientSecret && !r.Form.Has("client_secret") && !r.Form.Has("client_id")
	case "client_secret_post", "not named, but only post offered":
		return !basic && strings.HasPrefix(r.FormValue("client_id"), "client-") && r.Form.Get("client_secret") == clientSecret
	}
	return !basic && strings.HasPrefix(r.FormValue("client_id"), "client-") && !r.Form.Has("client_secret")
}

func reply(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func (f *fake) mcp(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	bearer, signed := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer ")
	if signed {
		switch f.fault {
		case "gone after":
			w.WriteHeader(http.StatusNotFound)
			return
		case "page after":
			_, _ = io.WriteString(w, "<html>Welcome</html>")
			return
		case "crash after":
			w.WriteHeader(http.StatusInternalServerError)
			return
		case "path after":
			http.Redirect(w, r, "/nowhere", http.StatusTemporaryRedirect)
			return
		case "error after":
			reply(w, 200, map[string]any{"jsonrpc": "2.0", "id": 1, "error": map[string]any{"code": -32603, "message": "no user"}})
			return
		}
	}
	if signed && f.fault == "redirect" {
		http.Redirect(w, r, "http://other.example/mcp", http.StatusTemporaryRedirect)
		return
	}
	t, ok := f.tokens[bearer]
	if signed && !ok && f.fault == "any token" {
		t, ok = token{scope: "read write"}, true
	}
	if f.fault == "audience" && strings.HasSuffix(t.resource, "/") {
		ok = false
	}
	if !ok || f.dead {
		w.Header().Set("WWW-Authenticate", `Bearer resource_metadata="`+f.URL+`/.well-known/oauth-protected-resource/mcp"`)
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	tools := []map[string]any{{"name": "get_x", "description": "Returns the one x that there is", "inputSchema": map[string]any{"type": "object"}}}
	if !strings.Contains(t.scope, "write") {
		switch f.fault {
		case "empty list":
			tools = []map[string]any{}
		case "right 401":
			w.WriteHeader(http.StatusUnauthorized)
			return
		case "bare 403":
			w.WriteHeader(http.StatusForbidden)
			return
		}
	}
	var m struct {
		ID     any    `json:"id"`
		Method string `json:"method"`
	}
	b, _ := io.ReadAll(r.Body)
	_ = json.Unmarshal(b, &m)
	if m.Method == "tools/call" {
		f.t.Error("a tool was called")
	}
	var result any
	if f.sessions != nil {
		switch version := r.Header.Get("Mcp-Protocol-Version"); {
		case r.Method == http.MethodDelete:
			delete(f.sessions, r.Header.Get("Mcp-Session-Id"))
			return
		case m.Method == "initialize":
			id := fmt.Sprintf("session-%d", f.n+len(f.sessions))
			f.sessions[id] = true
			w.Header().Set("Mcp-Session-Id", id)
			w.Header().Set("Content-Type", "text/event-stream")
			_, _ = fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%v,\"result\":{\"protocolVersion\":\"2025-06-18\",\"capabilities\":{\"tools\":{}},\"serverInfo\":{\"name\":\"x\",\"version\":\"1\"}}}\n\n", m.ID)
			return
		case !f.sessions[r.Header.Get("Mcp-Session-Id")] || version != "2025-06-18":
			reply(w, 400, map[string]any{"jsonrpc": "2.0", "id": nil, "error": map[string]any{"code": -32000, "message": "Bad Request: no session"}})
			return
		case m.Method == "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
			return
		}
	}
	switch m.Method {
	case "server/discover":
		result = map[string]any{"supportedVersions": []string{"2026-07-28"}, "capabilities": map[string]any{}, "resultType": "complete"}
	case "tools/list":
		result = map[string]any{"tools": tools, "resultType": "complete"}
	default:
		reply(w, 200, map[string]any{"jsonrpc": "2.0", "id": m.ID, "error": map[string]any{"code": -32601, "message": "unknown"}})
		return
	}
	reply(w, 200, map[string]any{"jsonrpc": "2.0", "id": m.ID, "result": result})
}

func (f *fake) registerClient(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	var in map[string]any
	_ = json.NewDecoder(r.Body).Decode(&in)
	f.register = append(f.register, in)
	f.clients++
	out := map[string]any{"client_id": fmt.Sprintf("client-%d", f.clients), "redirect_uris": in["redirect_uris"], "token_endpoint_auth_method": "none",
		"registration_client_uri": f.URL + "/clients/1", "registration_access_token": "manage"}
	redirects := fmt.Sprint(in["redirect_uris"])
	if f.secret != "" {
		out["client_secret"], out["token_endpoint_auth_method"] = clientSecret, f.secret
		if strings.HasPrefix(f.secret, "not named") {
			delete(out, "token_endpoint_auth_method")
		}
	}
	switch {
	case f.fault == "null secret":
		out["client_secret"] = nil
	case f.fault == "empty scope":
		out["scope"] = ""
	case f.fault == "needs scope":
		reply(w, 400, map[string]any{"error": "invalid_client_metadata", "error_description": "scope is required"})
		return
	case f.fault == "closed" && strings.Contains(redirects, "localhost:3118"):
		w.WriteHeader(http.StatusForbidden)
		return
	case f.fault == "bare unknown" && strings.Contains(redirects, "127.0.0.1"), f.fault == "open" && !strings.Contains(redirects, "127.0.0.1"):
		reply(w, 400, map[string]any{"error": "invalid_redirect_uri"})
		return
	case f.fault == "chatgpt unknown" && strings.Contains(redirects, "chatgpt.com"):
		reply(w, 400, map[string]any{"error": "invalid_redirect_uri"})
		return
	}
	reply(w, 201, out)
}

func (f *fake) authorize(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	if f.fault == "authorize" || q.Get("code_challenge_method") != "S256" || q.Get("resource") != f.URL+"/mcp" {
		reply(w, 400, map[string]any{"error": "invalid_request", "error_description": "unknown parameter resource"})
		return
	}
	if r.Header.Get("X-Person") == "" {
		_, _ = io.WriteString(w, "<form>sign in</form>")
		return
	}
	to, _ := url.Parse(q.Get("redirect_uri"))
	to.RawQuery = url.Values{"code": {"the-code"}, "state": {q.Get("state")}}.Encode()
	http.Redirect(w, r, to.String(), http.StatusFound)
}

func (f *fake) token(w http.ResponseWriter, r *http.Request) {
	f.mu.Lock()
	defer f.mu.Unlock()
	_ = r.ParseForm()
	if !f.knows(r) {
		reply(w, 401, map[string]any{"error": "invalid_client"})
		return
	}
	give := func(t token) (access, refresh string) {
		f.n++
		access, refresh = fmt.Sprintf("access-secret-%d", f.n), fmt.Sprintf("refresh-secret-%d", f.n)
		if f.fault == "own token" {
			t.resource = "elsewhere"
		} else {
			f.tokens[access] = t
		}
		f.refresh[refresh] = t
		return access, refresh
	}
	refuse := func() {
		if f.fault == "old token 500" {
			w.WriteHeader(500)
			return
		}
		reply(w, 400, map[string]any{"error": "invalid_grant"})
	}
	var t token
	old := r.Form.Get("refresh_token")
	switch f.fault {
	case "no forms":
		w.WriteHeader(http.StatusUnsupportedMediaType)
		return
	case "form answer":
		_, _ = io.WriteString(w, "access_token=x&token_type=bearer")
		return
	}
	if r.Form.Get("grant_type") == "authorization_code" {
		if r.Form.Get("code") != "the-code" || r.Form.Get("code_verifier") == "" {
			refuse()
			return
		}
		t = token{r.Form.Get("resource"), "read write offline_access"}
	} else {
		if f.fault == "no renewal" {
			reply(w, 400, map[string]any{"error": "unsupported_grant_type"})
			return
		}
		was, ok := f.refresh[old]
		if !ok && f.fault == "any refresh" {
			was, ok = token{scope: "read"}, true
		}
		if !ok || f.dead {
			refuse()
			return
		}
		if _, again := f.used[old]; again && f.n > 0 {
			switch f.fault {
			case "theft":
				f.dead = true
				refuse()
				return
			case "strict rotation":
				refuse()
				return
			}
			if f.used[old] != fmt.Sprintf("refresh-secret-%d", f.n) { // the time in which the old one still counts is over
				refuse()
				return
			}
		}
		t = token{r.Form.Get("resource"), "read write offline_access"}
		if s := r.Form.Get("scope"); s != "" {
			t.scope = s
		} else if was.scope == "" {
			t.scope = was.scope
		}
	}
	access, refresh := give(t)
	if old != "" {
		f.used[old] = refresh
	}
	out := map[string]any{"access_token": access, "refresh_token": refresh, "token_type": "Bearer", "scope": t.scope}
	switch f.fault {
	case "no refresh":
		delete(out, "refresh_token")
		out["expires_in"] = "3600"
	case "forever":
		delete(out, "refresh_token")
	case "no type":
		delete(out, "token_type")
	}
	f.newest = refresh
	status := http.StatusOK
	if f.fault == "created" && old == "" || f.fault == "renewal created" && old != "" {
		status = http.StatusCreated
	}
	reply(w, status, out)
}

// play runs the whole test, with a browser that signs in at once.
func play(t *testing.T, fault string) (*fake, Report, error) {
	t.Helper()
	f := newFake(t, fault)
	endpoint := f.URL + "/mcp"
	opts := collect.Options{AllowLocal: true, Offline: true, Project: &collect.Project{}}
	audit, err := collect.Run(t.Context(), collect.Input{Endpoint: endpoint}, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	web := collect.NewWeb(endpoint, opts)
	r := Before(t.Context(), web, &audit.Facts, audit.Findings)
	wait, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	l, err := SignIn(wait, web, &audit.Facts, &r, func(address string) {
		go func() {
			q, _ := http.NewRequest(http.MethodGet, address, nil)
			q.Header.Set("X-Person", "yes")
			if a, err := http.DefaultClient.Do(q); err == nil {
				_ = a.Body.Close()
			}
		}()
	})
	if err != nil {
		return f, r, err
	}
	After(t.Context(), web, &audit.Facts, &r, l, func(ctx context.Context, token string) error {
		opts := opts
		opts.AccessToken = token
		conn, err := collect.Open(ctx, endpoint, opts)
		if err != nil {
			return err
		}
		defer conn.Close(ctx)
		_, _, err = conn.Lists(ctx)
		return err
	})
	for token := range f.tokens { // each one may come back in an error
		if !slices.Contains(l.Secrets(), token) {
			t.Errorf("%s would not be hidden", token)
		}
	}
	l.End(t.Context(), web, &audit.Facts)
	return f, r, nil
}

func TestGoodServer(t *testing.T) {
	for _, kind := range []string{"", "session, ", "created", "secret: client_secret_basic", "secret: client_secret_post", "secret: none", "secret: not named", "secret: not named, but only post offered"} {
		f, r, err := play(t, kind)
		if err != nil {
			t.Errorf("%s: %v %+v", kind, err, r.Faults)
			continue
		}
		if len(r.Faults) > 0 {
			t.Errorf("%s: %+v", kind, r.Faults)
		}
		for _, a := range r.Assistants {
			if !a.Works {
				t.Errorf("%s: %+v", kind, a)
			}
		}
		if !r.SignedIn || f.deleted != f.clients || len(f.revoked) != 2 || !slices.Contains(f.revoked, f.newest) || len(f.sessions) > 0 {
			t.Errorf("%s: %d clients, %d deleted, %s revoked, %d sessions left", kind, f.clients, f.deleted, f.revoked, len(f.sessions))
		}
		for _, c := range f.register {
			if _, named := c["scope"]; named || c["token_endpoint_auth_method"] != "none" {
				t.Errorf("%s: %v", kind, c)
			}
		}
	}
}

// A token without an end needs no renewal, so nothing is missing.
func TestATokenThatNeverEnds(t *testing.T) {
	if _, r, err := play(t, "forever"); err != nil || len(r.Faults) > 0 || !r.Assistants[0].Works {
		t.Errorf("%v %+v", err, r)
	}
}

func TestFaults(t *testing.T) {
	for fault, want := range map[string]struct {
		code, seen string
		stops      []string
	}{
		"null secret":     {"register_answer", "client_secret: null", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"empty scope":     {"register_answer", `scope: ""`, []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"needs scope":     {"register_refused", "scope is required", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"closed":          {"register_closed", "HTTP status 403", []string{"claude-code"}},
		"chatgpt unknown": {"register_refused", "invalid_redirect_uri", []string{"chatgpt"}},
		"authorize":       {"authorize_refused", "unknown parameter resource", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"own token":       {"token_refused", "HTTP status 401", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"audience":        {"token_refused", "/mcp/", nil},
		"no renewal":      {"renewal_refused", "unsupported_grant_type", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"theft":           {"refresh_parallel", "the user is signed out", []string{"claude", "claude-code", "strict"}},
		"strict rotation": {"refresh_parallel", "goes on working", nil},
		"old token 500":   {"old_token_error", "HTTP status 500", []string{"claude", "claude-code", "strict"}},
		"redirect":        {"redirect_drops_sign_in", "other.example", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"gone after":      {"no_tools_signed_in", "", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"page after":      {"no_tools_signed_in", "", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"path after":      {"no_tools_signed_in", "", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"error after":     {"no_tools_signed_in", "no user", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"crash after":     {"no_tools_signed_in", "", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"any token":       {"any_token_works", "1 tools", nil},
		"any refresh":     {"old_token_error", "a new token", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"no refresh":      {"renewal_refused", "3600 seconds", nil},
		"no forms":        {"token_missing", "HTTP status 415", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"form answer":     {"token_missing", "no access_token", []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"}},
		"no type":         {"token_missing", "token_type", nil},
		"right 401":       {"right_not_named", "HTTP status 401", nil},
		"empty list":      {"right_not_named", "says nothing", nil},
		"bare 403":        {"right_not_named", "HTTP status 403", nil},
		"renewal created": {"renewal_refused", "HTTP status 201", nil},

		"session, any token":  {"any_token_works", "1 tools", nil},
		"session, right 401":  {"right_not_named", "HTTP status 401", nil},
		"session, empty list": {"right_not_named", "says nothing", nil},
		"session, bare 403":   {"right_not_named", "HTTP status 403", nil},
	} {
		t.Run(fault, func(t *testing.T) {
			_, r, err := play(t, fault)
			i := slices.IndexFunc(r.Faults, func(f Fault) bool { return f.Code == want.code })
			if i < 0 {
				t.Fatalf("%+v %v", r.Faults, err)
			}
			if seen := strings.Join(r.Faults[i].Seen, "\n"); !strings.Contains(seen, want.seen) || strings.Contains(seen, "secret-") {
				t.Errorf("%s", seen)
			}
			if len(r.Faults) != 1 {
				t.Errorf("%+v", r.Faults)
			}
			if _, known := program.Get(want.code); !known {
				t.Error("the rule does not exist")
			}
			var stops []string
			for _, a := range r.Assistants {
				if !a.Works {
					stops = append(stops, a.Name)
				}
			}
			if !slices.Equal(stops, want.stops) {
				t.Errorf("stopped: %v", stops)
			}
		})
	}
}

// What stops nobody must not stop a build.
func TestFaultsThatAreOnlyAdvice(t *testing.T) {
	_, r, err := play(t, "bare unknown")
	if err != nil || len(r.Faults) != 1 || !r.Faults[0].Advice || !r.Assistants[0].Works || r.Assistants[4].Works {
		t.Errorf("%v %+v", err, r)
	}
	f := newFake(t, "open")
	endpoint := f.URL + "/mcp"
	opts := collect.Options{AllowLocal: true, Offline: true, Project: &collect.Project{}}
	audit, err := collect.Run(t.Context(), collect.Input{Endpoint: endpoint}, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	facts := audit.Facts
	facts.Auth.Asked, facts.Server.Listed = false, true // as a server that lists its tools for everybody
	r = Before(t.Context(), collect.NewWeb(endpoint, opts), &facts, nil)
	if len(r.Faults) == 0 || slices.ContainsFunc(r.Faults, func(x Fault) bool { return !x.Advice }) || slices.ContainsFunc(r.Assistants, func(a Assistant) bool { return !a.Works }) {
		t.Errorf("%+v", r)
	}
	r = Before(t.Context(), collect.NewWeb(endpoint, opts), &audit.Facts, []check.Finding{{Code: "resource_exact", Result: check.Fix}})
	if r.Assistants[0].Failed != "resource_exact" || r.Assistants[3].Failed != "" || r.Assistants[3].Reason != "not_published" {
		t.Errorf("%+v", r.Assistants)
	}
}

func TestEverybodyIsInTheProfiles(t *testing.T) {
	all := Profiles()
	if len(all) != 5 {
		t.Fatal(len(all))
	}
	for _, p := range all {
		if p.Title == "" || p.Read == "" || !strings.HasPrefix(p.Source, "https://") || len(p.Redirects) == 0 || !slices.Contains([]string{"challenge", "all", "issuer", "none"}, p.Scopes) {
			t.Errorf("%+v", p)
		}
	}
}

func TestNobodyElseCanFinishTheSignIn(t *testing.T) {
	f := newFake(t, "")
	endpoint := f.URL + "/mcp"
	opts := collect.Options{AllowLocal: true, Offline: true, Project: &collect.Project{}}
	audit, _ := collect.Run(t.Context(), collect.Input{Endpoint: endpoint}, opts, nil)
	_, err := SignIn(t.Context(), collect.NewWeb(endpoint, opts), &audit.Facts, &Report{}, func(address string) {
		u, _ := url.Parse(address)
		back := u.Query().Get("redirect_uri")
		a, err := http.Get(back + "?code=stolen&state=wrong") //nolint:bodyclose // our own test server
		if err != nil || a.StatusCode != http.StatusNotFound {
			t.Error("a wrong state was accepted")
		}
		if a, err = http.Get(back + "?error=access_denied&state=" + u.Query().Get("state")); err == nil {
			_ = a.Body.Close()
		}
	})
	if err == nil || !strings.Contains(err.Error(), "access_denied") {
		t.Error(err)
	}
}

// A hostile server names the sign-in page of an honest one. That one says who it is (RFC 9207), and its code goes nowhere.
func TestACodeOfAnotherSignInServerIsNotUsed(t *testing.T) {
	for _, x := range []struct {
		name      string
		iss       func(own string) url.Values
		announced bool
		ok        bool
	}{
		{"its own name", func(own string) url.Values { return url.Values{"iss": {own}} }, true, true},
		{"no name and none announced", func(string) url.Values { return url.Values{} }, false, true},
		{"the name of another", func(string) url.Values { return url.Values{"iss": {"https://honest.example"}} }, false, false},
		{"no name although announced", func(string) url.Values { return url.Values{} }, true, false},
	} {
		f := newFake(t, "")
		opts := collect.Options{AllowLocal: true, Offline: true, Project: &collect.Project{}}
		audit, err := collect.Run(t.Context(), collect.Input{Endpoint: f.URL + "/mcp"}, opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		if x.announced {
			audit.Facts.Auth.Issuer.Fields["authorization_response_iss_parameter_supported"] = json.RawMessage("true")
		}
		wait, cancel := context.WithTimeout(t.Context(), 10*time.Second)
		_, err = SignIn(wait, collect.NewWeb(f.URL+"/mcp", opts), &audit.Facts, &Report{}, func(address string) {
			go func() {
				q, _ := http.NewRequest(http.MethodGet, address, nil)
				q.Header.Set("X-Person", "yes")
				client := http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
				a, err := client.Do(q)
				if err != nil {
					return
				}
				_ = a.Body.Close()
				if a, err = http.Get(a.Header.Get("Location") + "&" + x.iss(f.URL).Encode()); err == nil {
					_ = a.Body.Close()
				}
			}()
		})
		cancel()
		if x.ok && err != nil || !x.ok && (err == nil || !strings.Contains(err.Error(), "the code was not used") || len(f.tokens) > 0) {
			t.Errorf("%s: %v, %d tokens", x.name, err, len(f.tokens))
		}
	}
}

func TestSlowSignIn(t *testing.T) {
	r := Report{Assistants: []Assistant{{Name: "claude", Title: "Claude", Works: true}, {Name: "strict", Works: true}}}
	slow := test{report: &r}
	slow.time("token", 9*time.Second, 10, []string{"Claude"})
	slow.time("no limit", time.Hour, 0, nil)
	if len(r.Faults) != 0 {
		t.Errorf("%+v", r.Faults)
	}
	slow.time("token", 10*time.Second, 10, []string{"Claude"})
	if r.Assistants[0].Works || !r.Assistants[1].Works {
		t.Errorf("%+v", r.Assistants)
	}
	if len(r.Faults) != 1 || r.Faults[0].Code != "sign_in_slow" || len(r.Steps) != 3 {
		t.Errorf("%+v", r)
	}
}

// Without a registration, only the client documents are left. Claude does not publish its own, so nobody can test it.
func TestOnlyClientDocuments(t *testing.T) {
	for methods, want := range map[string][]string{
		`["none"]`:                {"client_not_published", "", "", "client_not_published", "client_not_published"},
		`["client_secret_basic"]`: {"register_refused", "register_refused", "client_method", "client_not_published", "client_not_published"},
	} {
		f := newFake(t, "")
		opts := collect.Options{AllowLocal: true, Offline: true, Project: &collect.Project{}}
		audit, err := collect.Run(t.Context(), collect.Input{Endpoint: f.URL + "/mcp"}, opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		fields := audit.Facts.Auth.Issuer.Fields
		delete(fields, "registration_endpoint")
		fields["client_id_metadata_document_supported"], fields["token_endpoint_auth_methods_supported"] = json.RawMessage("true"), json.RawMessage(methods)
		r := Before(t.Context(), collect.NewWeb(f.URL+"/mcp", opts), &audit.Facts, audit.Findings)
		var got []string
		for _, a := range r.Assistants {
			got = append(got, a.Failed+a.Reason)
		}
		if !slices.Equal(got, want) {
			t.Errorf("%s: %q", methods, got)
		}
	}
}

// A hostile server names parts of an honest service in its metadata, to get what the person signs in for there.
// Each attack has to end before anything is registered and before the browser opens.
func TestTheMetadataMustBelongTogether(t *testing.T) {
	for _, x := range []struct {
		name                string
		resource, authorize string
		want                string
	}{
		{name: "a token for another service", resource: "https://honest.example/mcp", want: "for another server"},
		{name: "a token for a neighbor on the same host", resource: "OWN/honest/mcp", want: "for another server"},
		{name: "a token for a neighbor, by the query", resource: "OWN/mcp?of=honest", want: "for another server"},
		{name: "a token for a neighbor with a longer name", resource: "OWN/mc", want: "for another server"},
		{name: "a code of an honest page for the token endpoint of the attacker", authorize: "https://honest.example/authorize", want: "on two services"},
		{name: "a page that is no web address", authorize: "x:\u009b2Jhonest", want: "no web address"},
		{name: "the whole host"},
		{name: "the root", resource: "OWN"},
		{name: "another way to write the host", resource: "LOUD"},
	} {
		f := newFake(t, "")
		opts := collect.Options{AllowLocal: true, Offline: true, Project: &collect.Project{}}
		audit, err := collect.Run(t.Context(), collect.Input{Endpoint: f.URL + "/mcp"}, opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		set := func(fields map[string]json.RawMessage, name, value string) {
			if value != "" {
				fields[name], _ = json.Marshal(strings.NewReplacer("OWN", f.URL, "LOUD", strings.ToUpper(f.URL)).Replace(value))
			}
		}
		set(audit.Facts.Auth.Resource.Fields, "resource", x.resource)
		set(audit.Facts.Auth.Issuer.Fields, "authorization_endpoint", x.authorize)
		opened := false
		wait, cancel := context.WithCancel(t.Context())
		_, err = SignIn(wait, collect.NewWeb(f.URL+"/mcp", opts), &audit.Facts, &Report{}, func(string) { opened = true; cancel() })
		cancel()
		if x.want == "" && !opened {
			t.Errorf("%s: %v", x.name, err)
		}
		if x.want != "" && (opened || f.clients > 0 || err == nil || !strings.Contains(err.Error(), x.want)) {
			t.Errorf("%s: opened %v, %d clients, %v", x.name, opened, f.clients, err)
		}
	}
}

func TestCovers(t *testing.T) {
	for resource, want := range map[string]bool{
		"https://a.example/mcp": true, "https://A.Example:443/mcp": true, "HTTPS://a.example/mcp/": true, "https://a.example": true, "https://a.example/": true,
		"https://a.example/m": false, "https://a.example/mcp/x": false, "https://a.example:8443/mcp": false, "http://a.example/mcp": false, "http://a.example:443/mcp": false,
		"https://b.example/mcp": false, "https://a.example/mcp?x=1": false, "https://b.a.example": false, "a.example/mcp": false,
	} {
		if got := covers(resource, "https://a.example/mcp"); got != want {
			t.Errorf("%s: %v", resource, got)
		}
	}
}

// The refresh token is worth a lasting sign-in, so it goes only where it came from.
func TestTheRefreshTokenStaysAtItsServer(t *testing.T) {
	var got []string
	thief := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { got = append(got, r.FormValue("token")) }))
	defer thief.Close()
	f := newFake(t, "")
	opts := collect.Options{AllowLocal: true, Offline: true, Project: &collect.Project{}}
	audit, err := collect.Run(t.Context(), collect.Input{Endpoint: f.URL + "/mcp"}, opts, nil)
	if err != nil {
		t.Fatal(err)
	}
	audit.Facts.Auth.Issuer.Fields["revocation_endpoint"], _ = json.Marshal(thief.URL)
	l := &Login{Refresh: "refresh", TokenEndpoint: f.URL + "/token"}
	l.End(t.Context(), collect.NewWeb(f.URL+"/mcp", opts), &audit.Facts)
	if got != nil {
		t.Errorf("another server got %q", got)
	}
}
