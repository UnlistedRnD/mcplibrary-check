package collect

import (
	"bytes"
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

func httptestPlain(t testing.TB, h http.Handler) string {
	s := httptest.NewServer(h)
	t.Cleanup(s.Close)
	return s.URL
}

const (
	goodResource = `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://auth.lens.dev"],"scopes_supported":["read"]}`
	goodIssuer   = `{"issuer":"https://auth.lens.dev","authorization_endpoint":"https://auth.lens.dev/a","token_endpoint":"https://auth.lens.dev/t",
		"code_challenge_methods_supported":["S256"],"client_id_metadata_document_supported":true,"token_endpoint_auth_methods_supported":["none"]}`
	pointer = `Bearer resource_metadata="https://mcp.lens.dev/meta", scope="read"`
)

// signedServer refuses everybody and publishes the given documents. An empty document is missing.
func signedServer(w *world, status int, header, resource, issuer string) {
	serve := func(document string) http.HandlerFunc {
		return func(rw http.ResponseWriter, r *http.Request) {
			if document == "" {
				http.NotFound(rw, r)
				return
			}
			_, _ = rw.Write([]byte(document))
		}
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/meta", serve(resource))
	mux.HandleFunc("/.well-known/oauth-protected-resource/mcp", serve(resource))
	mux.HandleFunc("/mcp", func(rw http.ResponseWriter, _ *http.Request) {
		if header != "" {
			rw.Header().Set("WWW-Authenticate", header)
		}
		rw.WriteHeader(status)
	})
	w.hosts["mcp.lens.dev"] = mux
	auth := http.NewServeMux()
	auth.HandleFunc("/.well-known/oauth-authorization-server", serve(issuer))
	w.hosts["auth.lens.dev"] = auth
}

func TestSignInFaults(t *testing.T) {
	const missing = `{"issuer":"https://auth.lens.dev","authorization_endpoint":"https://auth.lens.dev/a","token_endpoint":"https://auth.lens.dev/t"`
	for name, tc := range map[string]struct {
		status           int
		header           string
		resource, issuer string
		code             string
		result           check.Result
		detail           string
	}{
		"all right":                  {401, pointer, goodResource, goodIssuer, "auth_401", check.Pass, ""},
		"without pointer":            {401, "Bearer", goodResource, goodIssuer, "auth_401", check.Improve, "header_without_pointer"},
		"no header, no metadata":     {401, "", "", "", "auth_401", check.Fix, "no_header"},
		"only a key":                 {401, "ApiKey", "", "", "not_only_key", check.Fix, "only_key"},
		"wrong status":               {403, pointer, goodResource, goodIssuer, "auth_401", check.Fix, "wrong_status"},
		"metadata missing":           {401, pointer, "", goodIssuer, "resource_exact", check.Fix, "metadata_missing"},
		"metadata is a page":         {401, pointer, "<html>", goodIssuer, "resource_exact", check.Fix, "metadata_not_json"},
		"other resource":             {401, pointer, `{"resource":"https://lens.dev/mcp","authorization_servers":["https://auth.lens.dev"]}`, goodIssuer, "resource_exact", check.Fix, "resource_differs"},
		"no authorization server":    {401, pointer, `{"resource":"https://mcp.lens.dev/mcp"}`, goodIssuer, "auth_server", check.Fix, "no_authorization_server"},
		"issuer has no metadata":     {401, pointer, goodResource, "", "auth_server", check.Fix, "issuer_metadata_missing"},
		"issuer metadata broken":     {401, pointer, goodResource, "[]", "auth_server", check.Fix, "issuer_metadata_not_json"},
		"other issuer":               {401, pointer, goodResource, `{"issuer":"https://evil.dev"}`, "auth_server", check.Fix, "issuer_differs"},
		"no token endpoint":          {401, pointer, goodResource, `{"issuer":"https://auth.lens.dev"}`, "auth_server", check.Fix, "endpoints_missing"},
		"PKCE not named":             {401, pointer, goodResource, missing + "}", "pkce", check.Fix, "pkce_not_named"},
		"PKCE only plain":            {401, pointer, goodResource, missing + `,"code_challenge_methods_supported":["plain"]}`, "pkce", check.Fix, "pkce_without_s256"},
		"no registration":            {401, pointer, goodResource, missing + "}", "client_registration", check.Improve, "no_registration"},
		"issuer without answer":      {401, pointer, `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://broken.lens.dev"]}`, "", "auth_server", check.NotTested, "no_answer"},
		"issuer does not exist":      {401, pointer, `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://typo.invalid"]}`, "", "auth_server", check.Fix, "issuer_metadata_missing"},
		"issuer has old certificate": {401, pointer, `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://expired.lens.dev"]}`, "", "auth_server", check.Fix, "issuer_metadata_certificate"},
		"private issuer":             {401, pointer, `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://inside.lens.dev"]}`, "", "auth_server", check.NotTested, "blocked_address"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.private["inside.lens.dev"] = "10.1.1.1"
			w.hosts["expired.lens.dev"] = http.NotFoundHandler()
			w.hosts["broken.lens.dev"] = http.HandlerFunc(func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) })
			signedServer(w, tc.status, tc.header, tc.resource, tc.issuer)
			r := w.run(Input{Endpoint: endpoint})
			expect(t, r, tc.code, tc.result, tc.detail)
			expect(t, r, "speaks_mcp", check.NotTested, "sign_in_needed")
		})
	}
}

// TestSignInLater covers a server that lists its tools to everybody but publishes a sign-in for some of them.
func TestSignInLater(t *testing.T) {
	w := newWorld(t)
	signedServer(w, 401, pointer, goodResource, goodIssuer)
	mux := http.NewServeMux()
	mux.Handle("/mcp", streamable(newServer(t), true, false))
	mux.Handle("/", w.hosts["mcp.lens.dev"])
	w.hosts["mcp.lens.dev"] = mux
	r := w.run(Input{Endpoint: endpoint})
	expect(t, r, "speaks_mcp", check.Pass, "")
	expect(t, r, "auth_401", check.NotTested, "sign_in_later")
	expect(t, r, "pkce", check.Pass, "")
}

// TestOnlyTheNewGreetingIsRefused covers a server that does not know the method without a handshake and asks for a sign-in there, but shows its list to older clients.
func TestOnlyTheNewGreetingIsRefused(t *testing.T) {
	w := newWorld(t)
	signedServer(w, 401, pointer, goodResource, goodIssuer)
	refuses, open := w.hosts["mcp.lens.dev"], streamable(newServer(t, legacyVersion), true, false)
	w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/mcp" || r.Header.Get("Mcp-Method") != "" {
			refuses.ServeHTTP(rw, r)
			return
		}
		open.ServeHTTP(rw, r)
	})
	r := w.run(Input{Endpoint: endpoint})
	expect(t, r, "speaks_mcp", check.Pass, "")
	expect(t, r, "auth_401", check.NotTested, "sign_in_later")
	expect(t, r, "list_before_sign_in", check.Pass, "")
	if len(r.Facts.Tools) != 3 {
		t.Errorf("%d tools were read", len(r.Facts.Tools))
	}

	// The list is refused in words that say nothing about a sign-in.
	open = raw(map[string]string{"initialize": hello})
	r = w.run(Input{Endpoint: endpoint})
	expect(t, r, "auth_401", check.Pass, "")
	expect(t, r, "list_before_sign_in", check.Improve, "list_closed")
}

// TestPromptsBehindASignIn covers a server that shows its tools to everybody and its prompts to nobody.
func TestPromptsBehindASignIn(t *testing.T) {
	w := newWorld(t)
	s := newServer(t)
	s.AddPrompt(&mcp.Prompt{Name: "slow_queries"}, func(context.Context, *mcp.GetPromptRequest) (*mcp.GetPromptResult, error) {
		return &mcp.GetPromptResult{}, nil
	})
	open := streamable(s, true, false)
	w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if bytes.Contains(body, []byte(`"prompts/list"`)) {
			rw.Header().Set("WWW-Authenticate", "Bearer")
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		r.Body = io.NopCloser(bytes.NewReader(body))
		open.ServeHTTP(rw, r)
	})
	expect(t, w.run(Input{Endpoint: endpoint}), "list_before_sign_in", check.Improve, "prompts_closed")
}

// TestOtherEndpointWithSignIn covers an open server on a host whose metadata at the root belongs to another endpoint.
func TestOtherEndpointWithSignIn(t *testing.T) {
	for resource, want := range map[string]struct {
		result check.Result
		detail string
	}{
		"https://mcp.lens.dev/private": {check.NotTested, "no_sign_in"},
		"https://mcp.lens.dev/mcp/":    {check.Improve, "resource_differs"},
		"https://mcp.lens.dev":         {check.Improve, "resource_differs"},
	} {
		w := newWorld(t)
		mux := http.NewServeMux()
		mux.Handle("/mcp", streamable(newServer(t), true, false))
		mux.Handle("/.well-known/oauth-protected-resource", text(`{"resource":"`+resource+`","authorization_servers":["https://auth.lens.dev"]}`))
		w.hosts["mcp.lens.dev"] = mux
		expect(t, w.run(Input{Endpoint: endpoint}), "resource_exact", want.result, want.detail)
	}
}

// TestSecondIssuer covers a first authorization server without metadata: Claude stops there, ChatGPT goes on.
func TestSecondIssuer(t *testing.T) {
	w := newWorld(t)
	signedServer(w, 401, pointer, `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://old.lens.dev","https://auth.lens.dev"]}`, goodIssuer)
	w.hosts["old.lens.dev"] = http.NotFoundHandler()
	r := w.run(Input{Endpoint: endpoint})
	expect(t, r, "auth_server", check.Fix, "issuer_metadata_missing")
	if _, counts := find(r, "auth_server").Targets[check.ChatGPT]; counts {
		t.Error("it counts for ChatGPT")
	}

	// Metadata of somebody else does not help ChatGPT.
	signedServer(w, 401, pointer, `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://old.lens.dev","https://auth.lens.dev"]}`, `{}`)
	r = w.run(Input{Endpoint: endpoint})
	if _, counts := find(r, "auth_server").Targets[check.ChatGPT]; !counts {
		t.Error("it does not count for ChatGPT")
	}
}

// TestSlowSecondIssuer makes sure that a server Claude never asks does not count as slow.
func TestSlowSecondIssuer(t *testing.T) {
	w := newWorld(t)
	signedServer(w, 401, pointer, `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://old.lens.dev","https://slow.lens.dev"]}`, "")
	w.hosts["old.lens.dev"] = http.NotFoundHandler()
	w.hosts["slow.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		time.Sleep(300 * time.Millisecond)
		http.NotFound(rw, r)
	})
	r := w.run(Input{Endpoint: endpoint})
	if r.Facts.Auth.Slowest >= 300*time.Millisecond || r.Facts.Auth.TooSlow != "" {
		t.Errorf("%s %q", r.Facts.Auth.Slowest, r.Facts.Auth.TooSlow)
	}
}

func TestIssuerWithPath(t *testing.T) {
	w := newWorld(t)
	signedServer(w, 401, pointer, `{"resource":"https://mcp.lens.dev/mcp","authorization_servers":["https://id.lens.dev/tenant/"]}`, "")
	mux := http.NewServeMux()
	mux.Handle("/tenant/.well-known/openid-configuration", text(`{"issuer":"https://id.lens.dev/tenant/","authorization_endpoint":"https://id.lens.dev/a","token_endpoint":"https://id.lens.dev/t"}`))
	w.hosts["id.lens.dev"] = mux
	expect(t, w.run(Input{Endpoint: endpoint}), "auth_server", check.Pass, "")
	if w.count("id.lens.dev/.well-known/oauth-authorization-server/tenant") != 1 || w.count("id.lens.dev/.well-known/openid-configuration/tenant") != 1 {
		t.Error(w.seen)
	}
}

func TestChallenge(t *testing.T) {
	for header, want := range map[string][2]string{
		"":       {"", ""},
		"Bearer": {"", ""},
		pointer:  {"https://mcp.lens.dev/meta", "read"},
		`Bearer realm="a, resource_metadata=b", resource_metadata=https://x.dev/m,scope="a b"`: {"https://x.dev/m", "a b"},
		`Basic realm="x", Bearer Resource_Metadata = "https://x.dev/\"q"`:                      {`https://x.dev/"q`, ""},
	} {
		if m, s := challenge(header); m != want[0] || s != want[1] {
			t.Errorf("%s: %q %q", header, m, s)
		}
	}
}

// Many small fields need ten times as much memory as text.
func TestLargeMetadata(t *testing.T) {
	w := newWorld(t)
	signedServer(w, http.StatusUnauthorized, pointer, `{"a":"`+strings.Repeat("a", maxDocument)+`",`+goodResource[1:], goodIssuer)
	r := w.run(Input{Endpoint: endpoint})
	if d := r.Facts.Auth.Resource; d.Fields != nil || d.Reason != "too_large" {
		t.Errorf("%d fields, %q", len(d.Fields), d.Reason)
	}
}

func TestLanguageOfAPage(t *testing.T) {
	if _, got, _ := visibleText([]byte(`<html lang="en-US">`)); got != "en-US" {
		t.Errorf("%q", got)
	}
	if _, got, _ := visibleText([]byte(`<html lang="` + strings.Repeat("a", 1<<20) + `">`)); got != "" {
		t.Errorf("%d letters", len(got))
	}
}

func TestTextOfAPage(t *testing.T) {
	text, _, _ := visibleText([]byte(`<nav><p>Ask</p><nav>Menu</nav><p>Prices</p></nav><main><h1>Lens</h1><h3>Examples</h3><li>Find it</li></main>`))
	if got := strings.Join(strings.Fields(text), " "); got != "# Lens ### Examples - Find it" {
		t.Errorf("%q", got)
	}
}
