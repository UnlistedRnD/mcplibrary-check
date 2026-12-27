package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

const endpoint = "https://mcp.lens.dev/mcp"

func TestTransports(t *testing.T) {
	for name, tc := range map[string]struct {
		handler   func(testing.TB) http.Handler
		transport check.Result
		newest    string
	}{
		"newest without sessions": {func(t testing.TB) http.Handler { return streamable(newServer(t), true, false) }, check.Pass, "2026-07-28"},
		"newest as plain JSON":    {func(t testing.TB) http.Handler { return streamable(newServer(t), true, true) }, check.Pass, "2026-07-28"},
		"handshake and session":   {func(t testing.TB) http.Handler { return streamable(newServer(t, "2025-11-25"), false, false) }, check.Pass, "2025-11-25"},
		"old event stream": {func(t testing.TB) http.Handler {
			s := newServer(t, "2025-11-25")
			mux := http.NewServeMux()
			mux.Handle("/mcp", mcp.NewSSEHandler(func(*http.Request) *mcp.Server { return s }, &mcp.SSEOptions{DisableLocalhostProtection: true}))
			return mux
		}, check.Improve, "2025-11-25"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.hosts["mcp.lens.dev"] = tc.handler(t)
			r := w.run(Input{Endpoint: endpoint})
			problem := ""
			if tc.transport != check.Pass {
				problem = "only_sse"
			}
			expect(t, r, "speaks_mcp", check.Pass, "")
			expect(t, r, "streamable_http", tc.transport, problem)
			expect(t, r, "certificate", check.Pass, "")
			expect(t, r, "ui_csp", check.Pass, "")
			expect(t, r, "bad_request", check.Pass, "")
			expect(t, r, "speed", check.Pass, "")
			if tc.transport == check.Pass {
				expect(t, r, "client_name", check.Pass, "")
				expect(t, r, "origin", check.Pass, "")
			}
			s := r.Facts.Server
			if len(r.Facts.Tools) != 3 || s.Title != "Postgres Lens" || s.Instructions == "" || !strings.Contains(strings.Join(s.Versions, " "), tc.newest) {
				t.Errorf("%d tools, %+v", len(r.Facts.Tools), s)
			}
			if r.Requests > int(defaultLimits.requests) {
				t.Errorf("%d requests", r.Requests)
			}
			t.Logf("%d requests", r.Requests)
		})
	}
}

// raw is a server that answers each method with a fixed result, or with an error if there is none.
func raw(results map[string]string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var m struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&m) != nil {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		if result := results[m.Method]; result != "" {
			_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"result":%s}`, m.ID, result)
			return
		}
		w.WriteHeader(http.StatusNotFound)
		_, _ = fmt.Fprintf(w, `{"jsonrpc":"2.0","id":%s,"error":{"code":-32601,"message":"Method not found"}}`, m.ID)
	})
}

const hello = `{"protocolVersion":"2025-11-25","serverInfo":{"name":"x","version":"1"},"capabilities":{}}`

func TestFaultyServers(t *testing.T) {
	oneTool := `{"tools":[{"name":"a","inputSchema":{"type":"object"}}]}`
	for name, tc := range map[string]struct {
		handler http.Handler
		code    string
		result  check.Result
		detail  string
	}{
		"web page":           {page("<h1>Hello</h1>"), "speaks_mcp", check.Fix, "not_mcp"},
		"nothing there":      {http.NotFoundHandler(), "speaks_mcp", check.Fix, "not_mcp"},
		"no list":            {raw(map[string]string{"initialize": hello}), "speaks_mcp", check.Fix, "tools_not_listed"},
		"list is no list":    {raw(map[string]string{"initialize": hello, "tools/list": `{"tools":"no"}`}), "speaks_mcp", check.Fix, "tools_not_listed"},
		"empty list":         {raw(map[string]string{"initialize": hello, "tools/list": `{"tools":[]}`}), "has_tools", check.Fix, "tools_empty"},
		"odd version":        {raw(map[string]string{"initialize": `{"protocolVersion":"one"}`, "tools/list": oneTool}), "protocol_age", check.Improve, "version_unknown"},
		"same cursor":        {raw(map[string]string{"initialize": hello, "tools/list": `{"nextCursor":"x",` + oneTool[1:]}), "tool_name_unique", check.NotTested, "too_large"},
		"same cursor, few":   {raw(map[string]string{"initialize": hello, "tools/list": `{"nextCursor":"x",` + oneTool[1:]}), "tool_count", check.NotTested, "too_large"},
		"accepts everything": {raw(map[string]string{"initialize": hello, "tools/list": oneTool, string(unknown): `{}`}), "bad_request", check.Improve, "no_proper_error"},
		"cloudflare page": {http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Cf-Mitigated", "challenge")
			w.WriteHeader(http.StatusForbidden)
		}), "not_blocked", check.Look, "firewall"},
		"only known addresses": {http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { http.Error(w, "Forbidden", http.StatusForbidden) }), "speaks_mcp", check.NotTested, "access_refused"},
		"refused as JSON-RPC":  {answers(http.StatusForbidden, `{"jsonrpc":"2.0","id":null,"error":{"code":-32000,"message":"Invalid origin"}}`), "speaks_mcp", check.NotTested, "access_refused"},
		"error of another API": {answers(http.StatusNotFound, `{"error":{"code":404,"message":"Not found"}}`), "speaks_mcp", check.Fix, "not_mcp"},
		"error of the server":  {answers(http.StatusInternalServerError, `{"jsonrpc":"2.0","id":1,"error":{"code":-32603,"message":"no database"}}`), "speaks_mcp", check.Fix, "tools_not_listed"},
		"refuses browsers": {http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.Header.Get("Origin") != "" {
				w.WriteHeader(http.StatusForbidden)
				return
			}
			raw(map[string]string{"initialize": hello, "tools/list": oneTool}).ServeHTTP(w, r)
		}), "origin", check.Improve, "origin_refused"},
		"too many requests": {http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusTooManyRequests) }), "speaks_mcp", check.NotTested, "rate_limited"},
		"server error":      {http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(http.StatusInternalServerError) }), "speaks_mcp", check.Fix, "not_mcp"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.hosts["mcp.lens.dev"] = tc.handler
			expect(t, w.run(Input{Endpoint: endpoint}), tc.code, tc.result, tc.detail)
		})
	}
}

func TestOtherListForOtherClient(t *testing.T) {
	w := newWorld(t)
	w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		id := "ours"
		if strings.Contains(string(body), otherName) || r.Header.Get("Mcp-Session-Id") == "theirs" {
			id = "theirs"
		}
		rw.Header().Set("Mcp-Session-Id", id)
		raw(map[string]string{"initialize": hello, "tools/list": `{"tools":[{"name":"` + id + `"}]}`}).ServeHTTP(rw, r)
	})
	r := w.run(Input{Endpoint: endpoint})
	expect(t, r, "client_name", check.Improve, "tools_differ")
	if seen := strings.Join(find(r, "client_name").Seen, " "); !strings.Contains(seen, "theirs") || !strings.Contains(seen, "ours") {
		t.Error(seen)
	}
}

func TestEndlessPages(t *testing.T) {
	w := newWorld(t)
	n := 0
	w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		n++
		raw(map[string]string{"initialize": hello, "tools/list": fmt.Sprintf(`{"nextCursor":"%d","tools":[{"name":"t%d"}]}`, n, n)}).ServeHTTP(rw, r)
	})
	r := w.run(Input{Endpoint: endpoint})
	expect(t, r, "tool_count", check.Improve, "many_tools")
	if len(r.Facts.Tools) != maxPages || r.Requests > int(defaultLimits.requests) {
		t.Errorf("%d tools, %d requests", len(r.Facts.Tools), r.Requests)
	}
}

// The pages of such a list all count, but nobody knows whether they are all.
func TestACursorThatComesAgain(t *testing.T) {
	for name, cursors := range map[string]map[string]string{"at once": {"": "a", "a": "b", "b": "b"}, "in a circle": {"": "a", "a": "b", "b": "a"}} {
		n := 0
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			var m struct {
				Params struct {
					Cursor string `json:"cursor"`
				} `json:"params"`
			}
			_ = json.Unmarshal(body, &m)
			if strings.Contains(string(body), "tools/list") {
				n++
			}
			raw(map[string]string{"initialize": hello, "tools/list": `{"nextCursor":"` + cursors[m.Params.Cursor] + `","tools":[{"name":"t` + m.Params.Cursor + `"}]}`}).ServeHTTP(w, r)
		}))
		defer srv.Close()
		opts := Options{AllowLocal: true, Offline: true, OwnName: true, Project: &Project{}}
		r, err := Run(t.Context(), Input{Endpoint: srv.URL + "/mcp"}, opts, nil)
		if err != nil {
			t.Fatal(err)
		}
		if len(r.Facts.Tools) != 3 || !r.Facts.MoreTools || !strings.Contains(r.Facts.Server.Wrong, "nextCursor") || n != 3 {
			t.Errorf("%s: %d tools of %d pages, more %v, %q", name, len(r.Facts.Tools), n, r.Facts.MoreTools, r.Facts.Server.Wrong)
		}
		conn, err := Open(t.Context(), srv.URL+"/mcp", opts)
		if err != nil {
			t.Fatal(err)
		}
		if _, _, err = conn.Lists(t.Context()); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "not read to its end") {
			t.Errorf("%s: %v", name, err)
		}
		conn.Close(t.Context())
	}
}

// Servers with a framework of their own answer a notification as well. Official clients do not read that.
func TestAnAnswerToANotification(t *testing.T) {
	for _, kind := range []string{"application/json", "text/event-stream"} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), string(initialized)) {
				w.Header().Set("Content-Type", kind)
				answer := `{"jsonrpc":"2.0","id":null,"result":{}}`
				if kind != "application/json" {
					answer = "data: " + answer + "\n\n"
				}
				_, _ = io.WriteString(w, answer)
				return
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			raw(map[string]string{"initialize": hello, "tools/list": `{"tools":[{"name":"a"}]}`}).ServeHTTP(w, r)
		}))
		defer srv.Close()
		r, err := Run(t.Context(), Input{Endpoint: srv.URL + "/mcp"}, Options{AllowLocal: true, Offline: true, Project: &Project{}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if s := r.Facts.Server; !s.Listed || s.Wrong != "" {
			t.Errorf("%s: %q", kind, s.Wrong)
		}
	}
}

func TestVersionsThatOfficialClientsTake(t *testing.T) {
	for version, ok := range map[string]bool{"2024-10-07": true, "2024-11-05": true, "2025-11-25": true, "2024-10-08": false, "": false} {
		s := &session{}
		s.legacyInfo(reply{result: json.RawMessage(strings.Replace(hello, "2025-11-25", version, 1))})
		if (s.wrong == "") != ok {
			t.Errorf("%q: %q", version, s.wrong)
		}
	}
}

// What went wrong is still known after it became a text, and a list has an end in time as well.
func TestWhyAListDidNotCome(t *testing.T) {
	const slow = 50 * time.Millisecond
	for name, c := range map[string]struct {
		list string
		wait time.Duration
		why  error
	}{
		"one huge tool":    {`{"tools":[{"name":"a","inputSchema":{"enum":[` + strings.Repeat("1,", check.MaxToolValues) + `1]}}]}`, 0, ErrTooLarge},
		"huge answer":      {`{"tools":[{"name":"` + strings.Repeat("a", 6<<20) + `"}]}`, 0, ErrTooLarge},
		"no end, but slow": {`{"nextCursor":"NEXT","tools":[]}`, slow, context.DeadlineExceeded},
		"prompts, no end":  {`{"tools":[]}`, slow, context.DeadlineExceeded},
	} {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), "/list") {
				time.Sleep(c.wait)
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			next := fmt.Sprint(time.Now().UnixNano())
			raw(map[string]string{"initialize": strings.Replace(hello, `"capabilities":{}`, `"capabilities":{"prompts":{}}`, 1), "tools/list": strings.Replace(c.list, "NEXT", next, 1),
				"prompts/list": `{"prompts":[],"nextCursor":"` + next + `"}`}).ServeHTTP(w, r)
		}))
		defer srv.Close()
		conn, err := Open(t.Context(), srv.URL+"/mcp", Options{AllowLocal: true})
		if err != nil {
			t.Fatal(err)
		}
		if conn.s.c.limits.audit != 5*time.Minute {
			t.Errorf("%s", conn.s.c.limits.audit)
		}
		conn.s.c.limits.audit = 3 * time.Second
		begin := time.Now()
		if _, _, err = conn.Lists(t.Context()); !errors.Is(err, c.why) {
			t.Errorf("%s: %v", name, err)
		}
		if took := time.Since(begin); took > 10*time.Second {
			t.Errorf("%s took %s", name, took)
		}
		conn.Close(t.Context())
	}
}

func TestCertificates(t *testing.T) {
	for _, host := range []string{"expired.lens.dev", "wrong.lens.dev", "unknown.lens.dev"} {
		w := newWorld(t)
		w.hosts[host] = streamable(newServer(t), true, false)
		r := w.run(Input{Endpoint: "https://" + host + "/mcp"})
		expect(t, r, "certificate", check.Fix, "certificate_refused")
		expect(t, r, "speaks_mcp", check.NotTested, "no_connection")
		if w.count("") != 0 {
			t.Errorf("%s: %d requests passed", host, w.count(""))
		}
	}
}

func TestLimits(t *testing.T) {
	small := func(change func(*limits)) func(*Options) {
		return func(o *Options) {
			o.limits = defaultLimits
			change(&o.limits)
		}
	}
	slow := http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-r.Context().Done():
		case <-time.After(5 * time.Second):
		}
	})
	endless := func(kind, chunk string) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", kind)
			for r.Context().Err() == nil {
				if _, err := io.WriteString(w, strings.Repeat(chunk, 100)); err != nil {
					return
				}
			}
		})
	}
	for name, tc := range map[string]struct {
		handler http.Handler
		change  func(*Options)
		code    string
		result  check.Result
		detail  string
	}{
		"slow server":    {slow, small(func(l *limits) { l.request = 50 * time.Millisecond }), "speaks_mcp", check.Fix, "no_answer"},
		"slow audit":     {slow, small(func(l *limits) { l.audit = 50 * time.Millisecond }), "speaks_mcp", check.NotTested, "limit"},
		"few requests":   {streamable(newServer(t, "2025-11-25"), false, false), small(func(l *limits) { l.requests = 2 }), "speaks_mcp", check.NotTested, "limit"},
		"endless answer": {endless("application/json", "[[[["), small(func(l *limits) { l.body = 1 << 16 }), "speaks_mcp", check.Fix, "no_answer"},
		"endless line":   {endless("text/event-stream", "data"), small(func(l *limits) { l.body = 1 << 16 }), "speaks_mcp", check.Fix, "no_answer"},
		"endless events": {endless("text/event-stream", "data: {}\n\n"), small(func(l *limits) { l.body = 1 << 16 }), "speaks_mcp", check.Fix, "no_answer"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.hosts["mcp.lens.dev"] = tc.handler
			opts := w.options()
			tc.change(&opts)
			start := time.Now()
			r := w.runWith(Input{Endpoint: endpoint}, opts)
			expect(t, r, tc.code, tc.result, tc.detail)
			if time.Since(start) > 4*time.Second {
				t.Errorf("took %s", time.Since(start))
			}
		})
	}
}

func TestRobots(t *testing.T) {
	w := newWorld(t)
	mux := http.NewServeMux()
	mux.Handle("/robots.txt", text("User-agent: MCPLibraryAudit\nDisallow: /\n"))
	mux.Handle("/", streamable(newServer(t), true, false))
	w.hosts["mcp.lens.dev"] = mux
	expect(t, w.run(Input{Endpoint: endpoint}), "speaks_mcp", check.NotTested, "refused_by_owner")
	if w.count("") != 1 {
		t.Errorf("sent more than the request for robots.txt: %v", w.seen)
	}

	for robots, want := range map[string]bool{
		"":                           false,
		"User-agent: *\nDisallow: /": false,
		"user-agent: mcplibraryaudit\r\ndisallow: /mcp # no\r\n":               true,
		"User-agent: MCPLibraryAudit\nDisallow: /\nAllow: /mcp":                false,
		"User-agent: MCPLibraryAudit\nDisallow: /private":                      false,
		"User-agent: MCPLibraryAudit\nDisallow:":                               false,
		"User-agent: a\nUser-agent: MCPLibraryAudit\nDisallow: /":              true,
		"User-agent: MCPLibraryAudit\nAllow: /\nUser-agent: b\nDisallow: /mcp": false,
	} {
		if got := refusedBy(robots, "/mcp"); got != want {
			t.Errorf("%q: %v", robots, got)
		}
	}
}

func TestPrivateAddresses(t *testing.T) {
	for _, address := range []string{"https://127.0.0.1/mcp", "https://[::1]/mcp", "https://10.0.0.1/mcp", "https://169.254.169.254/latest/meta-data",
		"https://[::ffff:127.0.0.1]/mcp", "https://[64:ff9b::7f00:1]/mcp", "https://localhost/mcp"} {
		r, err := Run(t.Context(), Input{Endpoint: address}, Options{}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if f := find(r, "public_https"); f.Result != check.Fix || f.Problem != "address_private" {
			t.Errorf("%s: %s %s", address, f.Result, f.Problem)
		}
		expect(t, r, "speaks_mcp", check.NotTested, "blocked_address")
	}
	for address, reason := range map[string]string{"http://mcp.lens.dev/mcp": "no_https", "https://mcp.lens.dev:22/mcp": "blocked_port"} {
		w := newWorld(t)
		w.hosts["mcp.lens.dev"] = text("")
		expect(t, w.run(Input{Endpoint: address}), "speaks_mcp", check.NotTested, reason)
		if w.count("") != 0 {
			t.Errorf("%s was opened", address)
		}
	}
	w := newWorld(t)
	w.private["mcp.lens.dev"] = "192.168.1.1"
	r := w.run(Input{Endpoint: endpoint})
	expect(t, r, "public_https", check.Fix, "address_private")
	expect(t, r, "speaks_mcp", check.NotTested, "blocked_address")
}

// TestRedirects makes sure that each step of a redirect is checked like the first address, for the server, its metadata and its pages.
func TestRedirects(t *testing.T) {
	for name, to := range map[string]string{
		"private name": "https://inside.lens.dev/", "plain HTTP": "http://mcp.lens.dev/", "other port": "https://mcp.lens.dev:6379/", "file": "file:///etc/passwd",
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.private["inside.lens.dev"] = "10.0.0.5"
			w.hosts["mcp.lens.dev"] = http.RedirectHandler(to, http.StatusTemporaryRedirect)
			w.hosts["lens.dev"] = http.RedirectHandler(to, http.StatusFound)
			r := w.run(Input{Endpoint: endpoint, Listing: check.Listing{Privacy: "https://lens.dev/privacy", Icon: "https://lens.dev/icon.png"}})
			for _, code := range []string{"speaks_mcp", "privacy_policy", "icon"} {
				if f := find(r, code); f.Result == check.Pass || f.Problem == "icon_not_found" {
					t.Errorf("%s: %s %s", code, f.Result, f.Problem)
				}
			}
		})
	}
	w := newWorld(t)
	w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		http.Redirect(rw, r, r.URL.Path+"x", http.StatusTemporaryRedirect)
	})
	r := w.run(Input{Endpoint: endpoint})
	if r.Requests > int(defaultLimits.requests) {
		t.Errorf("%d requests", r.Requests)
	}
	expect(t, r, "speaks_mcp", check.Fix, "no_answer")
}

func TestRedirectToAnotherDomain(t *testing.T) {
	w := newWorld(t)
	asked := func(rw http.ResponseWriter, r *http.Request) {
		t.Errorf("%s was asked", r.Host)
		rw.WriteHeader(http.StatusOK)
	}
	w.hosts["victim.dev"], w.hosts["b.github.io"] = http.HandlerFunc(asked), http.HandlerFunc(asked)
	for _, to := range []string{"https://victim.dev/mcp", "https://\uff56ictim.dev/mcp", "https://www.lens.dev/on"} {
		w.hosts["mcp.lens.dev"], w.hosts["lens.dev"] = http.RedirectHandler(to, http.StatusTemporaryRedirect), http.RedirectHandler(to, http.StatusFound)
		w.hosts["www.lens.dev"] = http.RedirectHandler("https://victim.dev/", http.StatusTemporaryRedirect) // in two steps
		r := w.run(Input{Endpoint: endpoint, Listing: check.Listing{Privacy: "https://lens.dev/privacy", Icon: "https://lens.dev/icon.png"}})
		expect(t, r, "speaks_mcp", check.Fix, "redirects_away")
		expect(t, r, "privacy_policy", check.NotTested, "redirects_away")
		expect(t, r, "icon", check.NotTested, "redirects_away")
	}
	if seen := strings.Join(find(w.run(Input{Endpoint: endpoint}), "speaks_mcp").Seen, ""); !strings.Contains(seen, "victim.dev") {
		t.Errorf("the finding does not name the domain: %s", seen)
	}
	w.hosts["a.github.io"] = http.RedirectHandler("https://b.github.io/mcp", http.StatusTemporaryRedirect)
	expect(t, w.run(Input{Endpoint: "https://a.github.io/mcp"}), "speaks_mcp", check.Fix, "redirects_away")

	w.hosts["www.lens.dev"] = streamable(newServer(t), true, false)
	w.hosts["mcp.lens.dev"] = http.RedirectHandler("https://www.lens.dev/mcp", http.StatusTemporaryRedirect)
	expect(t, w.run(Input{Endpoint: endpoint}), "speaks_mcp", check.Pass, "")
	if !sameDomain("github.com", "release-assets.githubusercontent.com") || sameDomain("lens.dev", "x.githubusercontent.com") {
		t.Error("files of releases")
	}
}

func TestLocalServerOnlyOnRequest(t *testing.T) {
	w := newWorld(t)
	local := httptestPlain(t, streamable(newServer(t), true, false))
	r, err := Run(t.Context(), Input{Endpoint: local}, Options{AllowLocal: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, r, "speaks_mcp", check.Pass, "")
	expect(t, r, "public_https", check.Fix, "address_private")
	r, err = Run(t.Context(), Input{Endpoint: local}, Options{}, nil)
	if err != nil {
		t.Fatal(err)
	}
	expect(t, r, "speaks_mcp", check.NotTested, "no_https")

	// A public server must not lead to this computer, even when local servers are allowed.
	opts := w.options()
	opts.AllowLocal = true
	w.private["localhost"] = "127.0.0.1"
	w.hosts["mcp.lens.dev"] = http.RedirectHandler(local, http.StatusTemporaryRedirect)
	expect(t, w.runWith(Input{Endpoint: endpoint}, opts), "speaks_mcp", check.Fix, "redirects_away")
}

func TestPastedList(t *testing.T) {
	w := newWorld(t)
	w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusUnauthorized) })
	expect(t, w.run(Input{Endpoint: endpoint}), "has_tools", check.NotTested, "needs_tool_list")
	expect(t, w.run(Input{Endpoint: endpoint, ToolList: []byte("no")}), "has_tools", check.NotTested, "unreadable_list")
	expect(t, w.run(Input{Endpoint: endpoint, ToolList: []byte(`[{"name": "a"}]`)}), "has_tools", check.Pass, "")
}

// A bare 403 of a server that publishes its sign-in is a wrong way to ask for it. Without such metadata nobody knows what it means.
func TestABareForbiddenAnswer(t *testing.T) {
	for _, published := range []bool{true, false} {
		var srv *httptest.Server
		srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			w.Header().Set("Content-Type", "application/json")
			switch {
			case r.URL.Path == "/mcp":
				w.WriteHeader(http.StatusForbidden)
				_, _ = io.WriteString(w, `{"error":"unauthorized"}`)
			case published && r.URL.Path == "/.well-known/oauth-protected-resource/mcp":
				_, _ = io.WriteString(w, `{"resource":"`+srv.URL+`/mcp","authorization_servers":["`+srv.URL+`"]}`)
			default:
				w.WriteHeader(http.StatusNotFound)
			}
		}))
		defer srv.Close()
		r, err := Run(t.Context(), Input{Endpoint: srv.URL + "/mcp"}, Options{AllowLocal: true, Offline: true, Project: &Project{}}, nil)
		if err != nil {
			t.Fatal(err)
		}
		if s := r.Facts.Server; published && !s.Origin.OK {
			t.Errorf("a browser gets the same answer: %+v", s.Origin)
		}
		if r.Facts.Auth.Asked != published {
			t.Errorf("published %v: %+v", published, r.Facts.Auth)
		}
	}
}

func answers(status int, body string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		_, _ = fmt.Fprint(w, body)
	})
}
