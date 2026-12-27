package connect

import (
	"cmp"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
)

// Login is the sign-in of a person. It stays in memory, or goes into the keychain when they ask for it.
type Login struct {
	Endpoint string   `json:"endpoint"`
	Client   client   `json:"client"`
	Token    string   `json:"token"`
	Refresh  string   `json:"refresh,omitempty"`
	Scopes   []string `json:"scopes,omitempty"`
	Resource string   `json:"resource"`
	// TokenEndpoint is kept, so that a stored sign-in goes nowhere else.
	TokenEndpoint string `json:"token_endpoint"`
	// Seconds is how long the token lasts, as far as the server says it.
	Seconds int `json:"seconds,omitempty"`

	given  *given // shared by all renewals
	second string // the refresh token of another renewal at the same time, which is alive as well
}

// given is every token that this sign-in ever got. A server may repeat an earlier one in an error.
type given struct {
	mu     sync.Mutex
	tokens []string
}

func (g *given) add(tokens ...string) {
	g.mu.Lock()
	defer g.mu.Unlock()
	g.tokens = append(g.tokens, tokens...)
}

// Secrets returns what must never be shown.
func (l Login) Secrets() []string {
	out := []string{l.Token, l.Refresh, l.Client.Secret}
	if l.given != nil {
		l.given.mu.Lock()
		defer l.given.mu.Unlock()
		out = append(out, l.given.tokens...)
	}
	return out
}

// SignIn lets the person sign in once in their browser. open shows them the address. into gets what is wrong with the token.
func SignIn(ctx context.Context, web Sender, f *check.Facts, into *Report, open func(address string)) (*Login, error) {
	if !f.Auth.Asked && !f.Auth.Published() {
		return nil, ErrNoSignIn
	}
	issuer := f.Auth.Issuer
	switch {
	case !f.Auth.Published():
		return nil, errors.New("the metadata of the resource was not found, so nobody knows where to sign in")
	case len(f.Auth.Resource.List("authorization_servers")) == 0:
		return nil, errors.New("the metadata of the resource names no sign-in server")
	case !issuer.Found() || issuer.Text("token_endpoint") == "":
		return nil, errors.New("the sign-in server publishes no metadata, so nobody can sign in")
	case !isWeb(issuer.Text("authorization_endpoint")):
		return nil, errors.New("the address of the sign-in page is no web address, so nobody was sent there")
	case !covers(test{facts: f}.resource(), f.Endpoint):
		return nil, errors.New("the metadata asks for a sign-in for another server than the tested one, so nobody was sent there")
	case !issuer.True("authorization_response_iss_parameter_supported") && !sameDomain(issuer.Text("authorization_endpoint"), issuer.Text("token_endpoint")):
		// Such a page may be one of an honest service, whose code would then go to a stranger.
		return nil, errors.New("the sign-in page and the token endpoint are on two services and the answer would not say whose it is (iss), so nobody was sent there")
	}
	listener, err := (&net.ListenConfig{}).Listen(ctx, "tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	defer func() { _ = listener.Close() }()
	redirect := fmt.Sprintf("http://localhost:%d/callback", listener.Addr().(*net.TCPAddr).Port)

	r := &Report{}
	t := test{web, f, r}
	var c *client
	switch {
	case issuer.Text("registration_endpoint") != "":
		c = t.register(ctx, "", []string{redirect}, 0)
		if c.ID == "" {
			return nil, errors.New("the server refused to register this program: " + strings.Join(r.Faults[0].Seen, ", "))
		}
	case issuer.True("client_id_metadata_document_supported"):
		c = &client{ID: Profiles()[1].ClientDocument} // Claude Code signs in on any port of this computer, as we do
	default:
		return nil, errors.New("the server offers no way to register a client")
	}
	state, verifier := random(), random()
	var asked []string
	if asked = challenged(f.Auth.Header); asked == nil {
		asked = f.Auth.Resource.List("scopes_supported")
	}
	asked = slices.Clone(asked)
	if slices.Contains(issuer.List("scopes_supported"), "offline_access") && !slices.Contains(asked, "offline_access") {
		asked = append(asked, "offline_access")
	}
	address, err := t.request(c, redirect, asked, state, challengeOf(verifier))
	if err != nil {
		return nil, err
	}
	// Another sign-in server than ours means that the code belongs to somebody else (RFC 9207).
	ours := func(q url.Values) bool {
		if !q.Has("iss") {
			return !issuer.True("authorization_response_iss_parameter_supported")
		}
		listed := f.Auth.Resource.List("authorization_servers")
		return len(listed) > 0 && strings.TrimSuffix(q.Get("iss"), "/") == strings.TrimSuffix(listed[0], "/")
	}
	code, err := waitForCode(ctx, listener, state, ours, func() { open(address) })
	if err != nil {
		return nil, err
	}
	l := &Login{Endpoint: f.Endpoint, Client: *c, Scopes: asked, Resource: t.resource(), TokenEndpoint: issuer.Text("token_endpoint")}
	form := url.Values{"grant_type": {"authorization_code"}, "code": {code}, "redirect_uri": {redirect}, "code_verifier": {verifier}, "resource": {l.Resource}}
	next, page, err := l.token(ctx, web, form)
	t.report = into
	if err != nil || next == nil {
		if ctx.Err() != nil {
			return nil, err
		}
		seen := said(page, err)
		if err == nil && gave(page) {
			seen = fmt.Sprintf("HTTP status %d, but no access_token in a JSON answer", page.Status)
		}
		t.stop(titles(), "token_missing", seen)
		return nil, ErrNoToken
	}
	t.time("token", page.Took, 10, []string{"Claude", "Claude Code"})
	var kind struct {
		Type string `json:"token_type"`
	}
	if _ = check.Unmarshal(page.Body, &kind); !strings.EqualFold(kind.Type, "Bearer") {
		t.advise("token_missing", titles(), "token_type: "+cmp.Or(kind.Type, "not there"))
	}
	return next, nil
}

// waitForCode serves the one page to which the browser comes back.
func waitForCode(ctx context.Context, listener net.Listener, state string, ours func(url.Values) bool, begin func()) (string, error) {
	type result struct {
		code string
		err  error
	}
	done := make(chan result, 1)
	server := &http.Server{ReadHeaderTimeout: 10 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		if r.URL.Path != "/callback" || subtle.ConstantTimeCompare([]byte(q.Get("state")), []byte(state)) != 1 {
			http.NotFound(w, r)
			return
		}
		out := result{code: q.Get("code")}
		switch {
		case !q.Has("iss") && !ours(q):
			out = result{err: errors.New("the sign-in server says that it names itself in the field iss of its answer, but iss was not there, so the code was not used")}
		case !ours(q):
			out = result{err: errors.New("the answer came from another sign-in server than the one of this MCP server, so the code was not used")}
		case out.code == "":
			out.err = errors.New("the sign-in ended with: " + check.Clean(cmp.Or(q.Get("error")+" "+q.Get("error_description"), "no code"), 300))
		}
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		_, _ = w.Write([]byte("Done. You can close this window and go back to the terminal.\n"))
		select {
		case done <- out:
		default:
		}
	})}
	go func() { _ = server.Serve(listener) }()
	defer func() {
		stop, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Second)
		defer cancel()
		_ = server.Shutdown(stop) // the browser still gets its page
	}()
	begin()
	select {
	case r := <-done:
		return r.code, r.err
	case <-ctx.Done():
		return "", errors.New("nobody signed in in time")
	}
}

// token asks the token endpoint. Without a token in the answer, next is nil and page says why.
func (l *Login) token(ctx context.Context, web Sender, form url.Values) (next *Login, page collect.Page, err error) {
	header := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}, "Accept": {"application/json"}}
	l.Client.identify(header, form)
	page, err = web.Send(ctx, http.MethodPost, l.TokenEndpoint, header, []byte(form.Encode()))
	if err != nil {
		return nil, page, err
	}
	var v struct {
		Token   string `json:"access_token"`
		Refresh string `json:"refresh_token"`
		Scope   string `json:"scope"`
		Seconds any    `json:"expires_in"`
	}
	if !gave(page) || check.Unmarshal(page.Body, &v) != nil || v.Token == "" {
		return nil, page, nil
	}
	n := *l
	n.Token, n.Refresh = v.Token, cmp.Or(v.Refresh, l.Refresh)
	n.Seconds, _ = strconv.Atoi(fmt.Sprint(v.Seconds)) // some servers send a text
	if n.given == nil {
		n.given = &given{}
	}
	n.given.add(n.Token, n.Refresh)
	if v.Scope != "" {
		n.Scopes = strings.Fields(v.Scope)
	}
	return &n, page, nil
}

// gave says that a token can be in the answer. The standard asks for the status 200, and the official clients take 201 as well.
func gave(page collect.Page) bool {
	return page.Status == http.StatusOK || page.Status == http.StatusCreated
}

// Renew returns a new token for the same sign-in.
func (l *Login) Renew(ctx context.Context, web Sender) (*Login, error) {
	next, page, err := l.renew(ctx, web, nil)
	if err == nil && next == nil {
		err = errors.New(answer(page))
	}
	return next, err
}

func (l *Login) renew(ctx context.Context, web Sender, more url.Values) (*Login, collect.Page, error) {
	form := url.Values{"grant_type": {"refresh_token"}, "refresh_token": {l.Refresh}, "resource": {l.Resource}}
	for k, v := range more {
		form[k] = v
	}
	return l.token(ctx, web, form)
}

// End takes the sign-in back where the server that gave it offers that.
func (l *Login) End(ctx context.Context, web Sender, f *check.Facts) {
	address := f.Auth.Issuer.Text("revocation_endpoint")
	for _, token := range slices.Compact([]string{l.second, l.Refresh}) {
		if token == "" || !sameHost(address, l.TokenEndpoint) {
			continue
		}
		header, form := http.Header{"Content-Type": {"application/x-www-form-urlencoded"}}, url.Values{"token": {token}}
		l.Client.identify(header, form)
		_, _ = web.Send(ctx, http.MethodPost, address, header, []byte(form.Encode()))
	}
	test{web: web, facts: f, report: &Report{}}.forget(ctx, &l.Client)
}
