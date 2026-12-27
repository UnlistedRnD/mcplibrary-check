// Package connect plays the sign-in of each assistant and names the first step that fails.
// It behaves like the assistants as far as they publish what they do. It is none of them.
package connect

import (
	"cmp"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"embed"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
	"github.com/UnlistedRnD/mcplibrary-check/rules"
)

// Profile is what one assistant sends, as far as it is published.
type Profile struct {
	Name   string `json:"name"`
	Title  string `json:"title"`
	Read   string `json:"read"`
	Source string `json:"source"`
	// Redirects are the addresses it registers.
	Redirects []string `json:"redirects"`
	// ClientDocument is the address that serves as its client id where the server reads such documents.
	ClientDocument string `json:"client_document"`
	// Scopes says where the scopes of its request come from: the challenge, then the resource (challenge), all of the resource (all), the sign-in server (issuer) or nowhere (none).
	Scopes        string `json:"scopes"`
	OfflineAccess bool   `json:"offline_access"`
	// Seconds is how long it waits for one step, RenewalSeconds for a renewal. Zero is not published.
	Seconds        int `json:"seconds"`
	RenewalSeconds int `json:"renewal_seconds"`
}

//go:embed profiles/*.json
var files embed.FS

// Profiles returns all profiles in the order of the output.
func Profiles() []Profile {
	var out []Profile
	for _, name := range []string{"claude", "claude-code", "chatgpt", "grok-build", "strict"} {
		b, _ := files.ReadFile("profiles/" + name + ".json")
		var p Profile
		_ = check.Unmarshal(b, &p)
		out = append(out, p)
	}
	return out
}

// Assistant is the result for one profile.
type Assistant struct {
	Name  string `json:"name"`
	Title string `json:"title"`
	Works bool   `json:"works"`
	// Failed is the check that stops it.
	Failed string `json:"failed,omitempty"`
	// Reason says why it was not tested.
	Reason string `json:"reason,omitempty"`
}

// Fault is something that is wrong with the sign-in. Code names a rule of rules/program.
type Fault struct {
	Code       string
	Assistants []string
	Seen       []string
	// Advice says that nobody is stopped by it.
	Advice bool
}

// Step is how long one step of the sign-in took.
type Step struct {
	Name string `json:"name"`
	MS   int64  `json:"ms"`
}

// Report is the result of the whole test.
type Report struct {
	Assistants []Assistant `json:"assistants"`
	Steps      []Step      `json:"steps,omitempty"`
	// SignedIn says that the part after the sign-in was tested as well.
	SignedIn bool    `json:"signed_in"`
	Faults   []Fault `json:"-"`
	// Alone says that the command connect made it, so there is no other command that tests the rest.
	Alone bool `json:"-"`
	// Local says that the server is on this computer, where no assistant can reach it.
	Local bool `json:"-"`
}

// fault notes what is wrong. The same answer to several assistants is one fault.
func (r *Report) fault(code string, assistants []string, seen ...string) {
	for i := range seen {
		seen[i] = check.Clean(seen[i], 300)
	}
	for i, f := range r.Faults {
		if f.Code == code && len(seen) > 0 && f.Seen[0] == seen[0] {
			r.Faults[i].Assistants = add(f.Assistants, assistants)
			r.Faults[i].Seen = add(f.Seen, seen)
			return
		}
	}
	r.Faults = append(r.Faults, Fault{Code: code, Assistants: assistants, Seen: seen})
}

func add(to, more []string) []string {
	for _, s := range more {
		if !slices.Contains(to, s) {
			to = append(to, s)
		}
	}
	return to
}

// Sender sends one request without following a redirect.
type Sender interface {
	Send(ctx context.Context, method, address string, header http.Header, body []byte) (collect.Page, error)
}

type test struct {
	web    Sender
	facts  *check.Facts
	report *Report
}

// steps are the checks of the website that stop an assistant, in the order in which it meets them.
var steps = []string{"certificate", "speaks_mcp", "auth_401", "resource_exact", "auth_server", "pkce", "client_registration"}

// bare is the profile that is no assistant.
const bare = "The bare standard"

// Before tests everything up to the page where the person signs in. findings are those of the audit, whose facts are used again.
func Before(ctx context.Context, web Sender, f *check.Facts, findings []check.Finding) Report {
	r := Report{Local: collect.LocalEndpoint(f.Endpoint)}
	t := test{web, f, &r}
	stops := func(p Profile) string {
		for _, code := range steps {
			if slices.ContainsFunc(findings, func(x check.Finding) bool {
				// What is only advice for ChatGPT does not stop ChatGPT.
				return x.Code == code && x.Result == check.Fix && (p.Name != "chatgpt" || x.Targets[check.ChatGPT] == rules.Required)
			}) {
				return code
			}
		}
		return ""
	}
	asks := f.Auth.Asked || f.Auth.Published()
	// Nobody has to sign in, so what is wrong with the sign-in stops nobody.
	open := !f.Auth.Asked && f.Server.Listed && !slices.ContainsFunc(f.Tools, func(t check.Tool) bool { return t.SignIn })
	registered := map[string]*client{}
	for _, p := range Profiles() {
		a := Assistant{Name: p.Name, Title: p.Title}
		stopped := stops(p)
		switch {
		case stopped == "resource_exact" && p.Name == "grok-build": // only Claude and ChatGPT publish that they compare it
			a.Reason = "not_published"
		case stopped != "":
			a.Failed = stopped
		case !asks && !f.Server.Listed:
			a.Reason = "not_measured"
		case !asks:
			a.Works = true
		case !f.Auth.Issuer.Found():
			a.Reason = "no_metadata"
		default:
			a.Failed, a.Reason = t.signIn(ctx, p, registered)
			if open {
				a.Failed, a.Reason = "", ""
			}
			a.Works = a.Failed == "" && a.Reason == ""
		}
		r.Assistants = append(r.Assistants, a)
	}
	for _, c := range registered {
		t.forget(ctx, c)
	}
	for i, x := range r.Faults {
		r.Faults[i].Advice = x.Advice || open || len(x.Assistants) == 1 && x.Assistants[0] == bare
	}
	return r
}

type client struct {
	ID         string `json:"client_id"`
	Secret     string `json:"client_secret,omitempty"`
	Method     string `json:"token_endpoint_auth_method,omitempty"`
	manageURL  string
	manageWith string
	failed     string
	closed     bool
}

func (t test) signIn(ctx context.Context, p Profile, registered map[string]*client) (failed, reason string) {
	issuer := t.facts.Auth.Issuer
	documents := issuer.True("client_id_metadata_document_supported")
	none := slices.Contains(issuer.List("token_endpoint_auth_methods_supported"), "none")
	var c *client
	switch {
	case p.ClientDocument != "" && documents && none:
		c = &client{ID: p.ClientDocument}
	case issuer.Text("registration_endpoint") != "":
		key := strings.Join(p.Redirects, " ")
		if c = registered[key]; c == nil {
			c = t.register(ctx, p.Title, p.Redirects, p.Seconds)
			registered[key] = c
		}
	case documents && !none && strings.HasPrefix(p.Name, "claude"):
		// Claude reads such documents only where the method none is offered as well, and registers otherwise.
		t.report.fault("register_refused", []string{p.Title}, "the sign-in server reads client documents, but does not name the method none, and has no registration")
		return "register_refused", ""
	case p.ClientDocument != "" && documents:
		return "", "client_method"
	default:
		return "", "client_not_published"
	}
	if c.closed {
		return "", "register_closed"
	}
	if c.failed != "" {
		return c.failed, ""
	}
	return t.authorize(ctx, p, c)
}

// register asks for a public client without a scope, as the assistants do.
func (t test) register(ctx context.Context, title string, redirects []string, seconds int) *client {
	c := &client{}
	address := t.facts.Auth.Issuer.Text("registration_endpoint")
	body, _ := json.Marshal(map[string]any{
		"client_name": "MCP Library Check", "client_uri": "https://github.com/UnlistedRnD/mcplibrary-check", "redirect_uris": redirects,
		"grant_types": []string{"authorization_code", "refresh_token"}, "response_types": []string{"code"}, "token_endpoint_auth_method": "none"})
	r, err := t.web.Send(ctx, http.MethodPost, address, http.Header{"Content-Type": {"application/json"}, "Accept": {"application/json"}}, body)
	who := []string{title}
	refuse := func(seen string) *client {
		c.failed = "register_refused"
		t.report.fault(c.failed, who, seen, "redirect_uris: "+strings.Join(redirects, ", "))
		return c
	}
	if err != nil {
		return refuse(err.Error())
	}
	if t.time("registration", r.Took, seconds, who) {
		c.failed = "sign_in_slow"
	}
	if r.Status == http.StatusUnauthorized || r.Status == http.StatusForbidden {
		// Some servers let only assistants register that they know by name. We do not use the name of another program.
		c.closed = true
		t.report.fault("register_closed", who, answer(r), "redirect_uris: "+strings.Join(redirects, ", "))
		return c
	}
	if r.Status != http.StatusCreated && r.Status != http.StatusOK {
		return refuse(answer(r))
	}
	var fields map[string]json.RawMessage
	if check.Unmarshal(r.Body, &fields) != nil {
		return refuse("the answer is not JSON")
	}
	_ = check.Unmarshal(fields["client_id"], &c.ID)
	_ = check.Unmarshal(fields["client_secret"], &c.Secret)
	_ = check.Unmarshal(fields["token_endpoint_auth_method"], &c.Method)
	if c.Secret != "" && c.Method == "" {
		c.Method = usual(t.facts.Auth.Issuer.List("token_endpoint_auth_methods_supported"))
	}
	_ = check.Unmarshal(fields["registration_client_uri"], &c.manageURL)
	_ = check.Unmarshal(fields["registration_access_token"], &c.manageWith)
	if c.ID == "" {
		return refuse("the answer has no client_id")
	}
	var wrong []string
	for _, name := range slices.Sorted(keys(fields)) {
		if v := strings.TrimSpace(string(fields[name])); v == "null" || v == `""` {
			wrong = append(wrong, check.Clean(name, 60)+": "+v)
		}
	}
	if wrong != nil {
		c.failed = "register_answer"
		t.report.fault(c.failed, who, wrong...)
	}
	return c
}

const basic, post = "client_secret_basic", "client_secret_post"

// usual is how a client shows a secret when its registration does not say it: by HTTP Basic (RFC 7591, section 2),
// or as the official TypeScript client does it where the sign-in server offers only other ways.
func usual(offered []string) string {
	for _, method := range []string{basic, post} {
		if len(offered) == 0 || slices.Contains(offered, method) {
			return method
		}
	}
	return "none"
}

// identify says in a request who asks: in the header, in the form with the secret, or only by the id (RFC 6749, section 2.3.1).
func (c client) identify(header http.Header, form url.Values) {
	if c.Method == basic && c.Secret != "" {
		header.Set("Authorization", "Basic "+base64.StdEncoding.EncodeToString([]byte(url.QueryEscape(c.ID)+":"+url.QueryEscape(c.Secret))))
		return
	}
	form.Set("client_id", c.ID)
	if c.Method == post && c.Secret != "" {
		form.Set("client_secret", c.Secret)
	}
}

func keys(m map[string]json.RawMessage) func(func(string) bool) {
	return func(yield func(string) bool) {
		for k := range m {
			if !yield(k) {
				return
			}
		}
	}
}

// forget deletes a registration again where the server offers it.
func (t test) forget(ctx context.Context, c *client) {
	if c.manageURL != "" && c.manageWith != "" && sameHost(c.manageURL, t.facts.Auth.Issuer.Text("registration_endpoint")) {
		_, _ = t.web.Send(ctx, http.MethodDelete, c.manageURL, http.Header{"Authorization": {"Bearer " + c.manageWith}}, nil)
	}
}

func sameHost(a, b string) bool {
	x, errX := url.Parse(a)
	y, errY := url.Parse(b)
	return errX == nil && errY == nil && x.Host != "" && x.Scheme == y.Scheme && strings.EqualFold(x.Hostname(), y.Hostname()) && port(x) == port(y)
}

func isWeb(address string) bool {
	u, err := url.Parse(address)
	return err == nil && (u.Scheme == "https" || u.Scheme == "http") && u.Host != ""
}

func port(u *url.URL) string {
	if u.Port() == "" {
		return map[string]string{"https": "443", "http": "80"}[u.Scheme]
	}
	return u.Port()
}

// sameDomain says that two addresses belong to the same registered domain.
func sameDomain(a, b string) bool {
	x, errX := url.Parse(a)
	y, errY := url.Parse(b)
	return errX == nil && errY == nil && check.RegisteredDomain(x.Hostname()) == check.RegisteredDomain(y.Hostname())
}

// covers says that a token for this resource is meant for the endpoint: the same address, or a path above it at the same host. RFC 9728
// (section 3.3) wants exactly the address whose metadata was read. Many honest servers name only their host, so a path above is enough here.
func covers(resource, endpoint string) bool {
	r, errR := url.Parse(resource)
	e, errE := url.Parse(endpoint)
	return errR == nil && errE == nil && sameHost(resource, endpoint) && (r.RawQuery == "" || r.RawQuery == e.RawQuery) &&
		strings.HasPrefix(strings.TrimSuffix(e.Path, "/")+"/", strings.TrimSuffix(r.Path, "/")+"/")
}

// scopes returns what the profile asks for.
func (t test) scopes(p Profile) []string {
	auth := t.facts.Auth
	var out []string
	switch p.Scopes {
	case "none":
		return nil
	case "issuer":
		out = auth.Issuer.List("scopes_supported")
	case "all":
		out = auth.Resource.List("scopes_supported")
	default:
		if out = challenged(auth.Header); out == nil {
			out = auth.Resource.List("scopes_supported")
		}
	}
	out = slices.Clone(out)
	if p.OfflineAccess && !slices.Contains(out, "offline_access") && slices.Contains(auth.Issuer.List("scopes_supported"), "offline_access") {
		out = append(out, "offline_access")
	}
	return out
}

// challenged reads the scopes of a WWW-Authenticate header.
func challenged(header string) []string {
	_, rest, ok := strings.Cut(header, `scope="`)
	if !ok {
		return nil
	}
	list, _, _ := strings.Cut(rest, `"`)
	return strings.Fields(list)
}

func (t test) resource() string {
	return cmp.Or(t.facts.Auth.Resource.Text("resource"), t.facts.Endpoint)
}

func (t test) request(c *client, redirect string, scopes []string, state, challenge string) (string, error) {
	u, err := url.Parse(t.facts.Auth.Issuer.Text("authorization_endpoint"))
	if err != nil {
		return "", err
	}
	q := u.Query()
	for k, v := range map[string]string{"response_type": "code", "client_id": c.ID, "redirect_uri": redirect, "state": state,
		"code_challenge": challenge, "code_challenge_method": "S256", "resource": t.resource()} {
		q.Set(k, v)
	}
	if len(scopes) > 0 {
		q.Set("scope", strings.Join(scopes, " "))
	}
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// authorize opens the sign-in page as the browser would, without going further.
func (t test) authorize(ctx context.Context, p Profile, c *client) (failed, reason string) {
	address, err := t.request(c, p.Redirects[0], t.scopes(p), random(), challengeOf(random()))
	if err != nil {
		return "auth_server", ""
	}
	who := []string{p.Title}
	r, err := t.web.Send(ctx, http.MethodGet, address, http.Header{"Accept": {"text/html"}}, nil)
	refused := func(seen string) (string, string) {
		t.report.fault("authorize_refused", who, seen, "redirect_uri: "+p.Redirects[0], "client_id: "+c.ID)
		return "authorize_refused", ""
	}
	if err != nil {
		return refused(err.Error())
	}
	t.time("sign-in page", r.Took, 0, who)
	if r.Header.Get("Cf-Mitigated") != "" {
		return "", "firewall" // a browser gets through
	}
	if r.Status >= 400 {
		return refused(answer(r))
	}
	if to, err := url.Parse(r.Header.Get("Location")); err == nil && to.Query().Get("error") != "" {
		return refused(strings.TrimSuffix(to.Query().Get("error")+": "+to.Query().Get("error_description"), ": "))
	}
	return "", ""
}

func (t test) time(step string, took time.Duration, seconds int, who []string) (tooSlow bool) {
	t.report.Steps = append(t.report.Steps, Step{step, took.Milliseconds()})
	if seconds > 0 && took >= time.Duration(seconds)*time.Second {
		t.stop(who, "sign_in_slow", fmt.Sprintf("%s: %.0f seconds", step, took.Seconds()))
		return true
	}
	return false
}

// answer describes a refusal. Bodies may repeat what was sent, so only the fields of an OAuth error are shown.
func answer(r collect.Page) string {
	var e struct {
		Error       string `json:"error"`
		Description string `json:"error_description"`
	}
	_ = check.Unmarshal(r.Body, &e)
	s := fmt.Sprintf("HTTP status %d", r.Status)
	if e.Error != "" {
		s += ", " + e.Error
	}
	if e.Description != "" {
		s += ": " + e.Description
	}
	return check.Clean(s, 300)
}

func random() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b)
	return base64.RawURLEncoding.EncodeToString(b)
}

func challengeOf(verifier string) string {
	sum := sha256.Sum256([]byte(verifier))
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// ErrNoSignIn means that the server does not ask for a sign-in.
var ErrNoSignIn = errors.New("the server does not ask for a sign-in")

// ErrNoToken means that the person signed in, but the server gave no token. The report says why.
var ErrNoToken = errors.New("the server gave no token")
