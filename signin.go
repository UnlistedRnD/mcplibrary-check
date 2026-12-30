package check

import (
	"fmt"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/UnlistedRnD/mcplibrary-check/rules"
)

var signInChecks = []entry{
	{"list_before_sign_in", ServerPart, listBeforeSignIn},
	{"auth_401", ServerPart, auth401},
	{"resource_exact", ServerPart, whenAsked(resourceExact)},
	{"auth_server", ServerPart, whenAsked(authServer)},
	{"pkce", ServerPart, whenAsked(pkce)},
	{"client_registration", ServerPart, whenAsked(clientRegistration)},
	{"cimd_complete", ServerPart, whenAsked(cimdComplete)},
	{"oauth_https", ServerPart, whenAsked(oauthHTTPS)},
	{"oauth_speed", ServerPart, whenAsked(oauthSpeed)},
	{"scopes", ServerPart, whenAsked(scopes)},
	{"no_key_in_url", ServerPart, noKeyInURL},
	{"not_only_key", ServerPart, notOnlyKey},
}

// whenAsked lowers a fault to advice when neither the server nor one of its tools asks for a sign-in. The metadata may then belong to the
// gateway in front of it, and nobody knows whether an assistant will ever read it.
func whenAsked(run func(*Facts) outcome) func(*Facts) outcome {
	return func(f *Facts) outcome {
		o := run(f)
		if o.atMost == rules.None && !f.Auth.Asked && !slices.ContainsFunc(f.Tools, func(t Tool) bool { return t.SignIn }) {
			o.atMost = rules.Advice
		}
		return o
	}
}

// signIn returns the reason why the sign-in cannot be checked.
func (f *Facts) signIn() string {
	switch {
	case f.remote() != "":
		return f.remote()
	case f.Auth.Asked || f.Auth.Published():
		return ""
	case f.Server.Listed:
		return "no_sign_in"
	}
	return f.unlisted()
}

func listBeforeSignIn(f *Facts) outcome {
	switch {
	case f.remote() != "":
		return skip(f.remote())
	case f.Server.Closed:
		return fail("list_closed")
	case f.Server.PromptsClosed:
		return fail("prompts_closed")
	case !f.Server.Listed:
		return skip(f.unlisted())
	}
	return pass()
}

func auth401(f *Facts) outcome {
	a := f.Auth
	switch {
	case f.signIn() != "":
		return skip(f.signIn())
	case !a.Asked:
		return skip("sign_in_later")
	case a.Status != 401:
		return fail("wrong_status", fmt.Sprintf("HTTP status %d", a.Status))
	case a.Pointer != "":
		return pass(a.Header)
	case a.Resource.Found():
		return advise("header_without_pointer", "WWW-Authenticate: "+a.Header, "metadata found at "+shown(a.Resource.URL))
	case slices.Contains([]string{"no_answer", "timeout", "limit"}, a.Resource.Reason):
		return skip(a.Resource.Reason) // nobody knows whether the metadata is there
	case a.Header == "":
		return fail("no_header")
	}
	return fail("header_without_pointer", "WWW-Authenticate: "+a.Header)
}

func resourceExact(f *Facts) outcome {
	if r := f.signIn(); r != "" {
		return skip(r)
	}
	d := f.Auth.Resource
	if !d.Found() {
		return d.missing()
	}
	resource := d.Text("resource")
	if resource == "" {
		return fail("resource_missing", shown(d.URL))
	}
	if resource == f.Endpoint || atRoot(resource, f.Endpoint) {
		return pass(shown(resource))
	}
	return fail("resource_differs", "resource: "+shown(resource), "server: "+shown(f.Endpoint))
}

// atRoot says that both addresses are the same host without a path, where a final slash changes nothing.
func atRoot(a, b string) bool {
	u, err := url.Parse(b)
	return err == nil && u.Path == "/" && a+"/" == b || err == nil && u.Path == "" && a == b+"/"
}

func (d Document) missing() outcome {
	if d.Reason != "" {
		return skip(d.Reason)
	}
	return fail(d.Problem, shown(d.URL))
}

// firstIssuer returns the first authorization server of the resource metadata.
func (a Auth) firstIssuer() string {
	if l := a.Resource.List("authorization_servers"); len(l) > 0 {
		return l[0]
	}
	return ""
}

func authServer(f *Facts) outcome {
	if r := f.signIn(); r != "" {
		return skip(r)
	}
	a := f.Auth
	if !a.Resource.Found() {
		if a.Resource.Reason != "" {
			return skip(a.Resource.Reason)
		}
		return skip("no_metadata")
	}
	issuer := a.firstIssuer()
	switch {
	case issuer == "":
		return fail("no_authorization_server", shown(a.Resource.URL))
	case a.Issuer.Problem != "" && a.OtherIssuer:
		return fail("issuer_"+a.Issuer.Problem, shown(issuer)).forOnly(Claude, Quality)
	case a.Issuer.Problem != "":
		return fail("issuer_"+a.Issuer.Problem, shown(issuer))
	case !a.Issuer.Found():
		return skip(a.Issuer.Reason)
	}
	named := a.Issuer.Text("issuer")
	differs := []string{"listed: " + shown(issuer), "issuer: " + shown(named)}
	switch {
	case strings.TrimSuffix(named, "/") != strings.TrimSuffix(issuer, "/"):
		return fail("issuer_differs", differs...)
	case a.Issuer.Text("authorization_endpoint") == "" || a.Issuer.Text("token_endpoint") == "":
		return fail("endpoints_missing", shown(a.Issuer.URL))
	case named != issuer:
		return advise("issuer_differs", differs...)
	}
	return pass(shown(issuer))
}

// issuer returns the reason why the metadata of the authorization server is not known.
func (f *Facts) issuer() string {
	switch {
	case f.signIn() != "":
		return f.signIn()
	case f.Auth.Issuer.Found():
		return ""
	case f.Auth.Issuer.Reason != "":
		return f.Auth.Issuer.Reason
	}
	return "no_metadata"
}

func pkce(f *Facts) outcome {
	if r := f.issuer(); r != "" {
		return skip(r)
	}
	methods := f.Auth.Issuer.List("code_challenge_methods_supported")
	switch {
	case slices.Contains(methods, "S256"):
		return pass("S256")
	case len(methods) == 0:
		return fail("pkce_not_named", shown(f.Auth.Issuer.URL))
	}
	return fail("pkce_without_s256", strings.Join(methods, ", "))
}

func (d Document) cimd() bool { return d.True("client_id_metadata_document_supported") }

func clientRegistration(f *Facts) outcome {
	if r := f.issuer(); r != "" {
		return skip(r)
	}
	switch {
	case f.Auth.Issuer.cimd():
		return pass("CIMD")
	case f.Auth.Issuer.Text("registration_endpoint") != "":
		return pass("DCR")
	}
	return fail("no_registration", shown(f.Auth.Issuer.URL))
}

func cimdComplete(f *Facts) outcome {
	if r := f.issuer(); r != "" {
		return skip(r)
	}
	if !f.Auth.Issuer.cimd() {
		return skip("no_cimd")
	}
	methods := f.Auth.Issuer.List("token_endpoint_auth_methods_supported")
	if slices.Contains(methods, "none") {
		return pass()
	}
	return fail("cimd_without_none", "token_endpoint_auth_methods_supported: "+strings.Join(methods, ", "))
}

func oauthHTTPS(f *Facts) outcome {
	if r := f.signIn(); r != "" {
		return skip(r)
	}
	a := f.Auth
	addresses := append([]string{a.Pointer}, a.Resource.List("authorization_servers")...)
	for _, name := range []string{"issuer", "authorization_endpoint", "token_endpoint", "registration_endpoint", "revocation_endpoint", "jwks_uri"} {
		addresses = append(addresses, a.Issuer.Text(name))
	}
	var open evidence
	known := false
	for _, s := range addresses {
		if s == "" {
			continue
		}
		known = true
		if !strings.HasPrefix(strings.ToLower(s), "https://") {
			open.add(shown(s))
		}
	}
	switch {
	case open.n > 0:
		return fail("sign_in_not_https").with(open)
	case !known:
		return skip("no_metadata")
	}
	return pass()
}

func oauthSpeed(f *Facts) outcome {
	if r := f.signIn(); r != "" {
		return skip(r)
	}
	a := f.Auth
	seen := fmt.Sprintf("%.1f seconds", a.Slowest.Seconds())
	switch {
	case a.TooSlow != "":
		return fail("metadata_slow", shown(a.TooSlow))
	case a.Slowest >= 10*time.Second:
		return fail("metadata_slow", seen)
	case !a.Resource.Found():
		return skip("no_metadata")
	}
	return pass(seen)
}

// scopes does not count a list that only the authorization server has, because clients that follow the specification do not look there.
func scopes(f *Facts) outcome {
	if r := f.signIn(); r != "" {
		return skip(r)
	}
	a := f.Auth
	switch {
	case a.HeaderScopes:
		return pass("scope in WWW-Authenticate")
	case !a.Resource.Found():
		return skip("no_metadata")
	}
	if l := a.Resource.List("scopes_supported"); len(l) > 0 {
		return pass(strings.Join(l, " "))
	}
	if len(a.Issuer.List("scopes_supported")) > 0 {
		return fail("scopes_elsewhere", shown(a.Issuer.URL))
	}
	return fail("no_scopes", shown(a.Resource.URL))
}

func noKeyInURL(f *Facts) outcome {
	if f.Endpoint == "" {
		return skip("local_server")
	}
	u, err := url.Parse(f.Endpoint)
	if err != nil {
		return skip("no_connection")
	}
	var seen []string
	if u.User != nil {
		seen = append(seen, "user name or password before the host name")
	}
	for name := range u.Query() {
		if secretInput.MatchString(joined(name)) || slices.Contains([]string{"key", "token", "secret", "auth", "sig", "signature", "code"}, joined(name)) {
			seen = append(seen, "parameter "+name)
		}
	}
	if kind := FindSecret(f.Endpoint); kind != "" {
		seen = append(seen, kind)
	}
	if seen != nil {
		slices.Sort(seen)
		return fail("key_in_url", seen...)
	}
	return pass()
}

func notOnlyKey(f *Facts) outcome {
	if r := f.remote(); r != "" {
		return skip(r)
	}
	a := f.Auth
	switch {
	case !a.Asked && !f.Server.Listed:
		return skip(f.unlisted())
	case !a.Asked:
		return pass()
	case a.Resource.Reason != "":
		return skip(a.Resource.Reason)
	case a.Resource.Found() || a.Pointer != "":
		return pass()
	}
	return fail("only_key", "WWW-Authenticate: "+a.Header)
}
