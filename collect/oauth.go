package collect

import (
	"context"
	"encoding/json"
	"errors"
	"net"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

var challengeField = regexp.MustCompile(`([A-Za-z_]+)\s*=\s*(?:"((?:[^"\\]|\\.)*)"|([^\s,"]+))`)

// challenge reads the address of the metadata and the scopes from the header WWW-Authenticate.
func challenge(header string) (metadata, scope string) {
	for _, m := range challengeField.FindAllStringSubmatch(header, 20) {
		value := strings.ReplaceAll(m[2], `\`, "") + m[3]
		switch strings.ToLower(m[1]) {
		case "scope":
			scope = value
		case "resource_metadata":
			metadata = value
		}
	}
	return metadata, scope
}

// signIn reads what the server publishes about its sign-in. It registers nothing and signs nobody in.
// The root of an authorization server with a path belongs to somebody else, so it is not asked; OpenID also appends to the path.
func (a *audit) signIn(ctx context.Context, r reply, refused bool) {
	auth := &a.facts.Auth
	if refused {
		auth.Asked, auth.Status = true, r.status
		auth.Header = check.Plain(strings.Join(r.header.Values("WWW-Authenticate"), ", "), 1000)
		var scope string
		auth.Pointer, scope = challenge(auth.Header)
		auth.HeaderScopes = scope != ""
	} else if !a.facts.Server.Listed {
		return
	}
	addresses := []string{auth.Pointer}
	if auth.Pointer == "" {
		addresses = wellKnown(a.facts.Endpoint, "oauth-protected-resource")
	}
	resource := a.document(ctx, addresses)
	if !refused && (len(resource.List("authorization_servers")) == 0 || ofAnotherEndpoint(resource, a.facts.Endpoint)) {
		*auth = check.Auth{}
		return
	}
	auth.Resource = resource
	issuers := resource.List("authorization_servers")
	if len(issuers) == 0 {
		return
	}
	auth.Issuer = a.issuer(ctx, issuers[0])
	// ChatGPT tries each server of the list, Claude only the first.
	slowest, tooSlow := auth.Slowest, auth.TooSlow
	for _, other := range issuers[1:min(len(issuers), maxIssuers)] {
		if auth.Issuer.Problem == "" || auth.OtherIssuer {
			break
		}
		d := a.issuer(ctx, other)
		auth.OtherIssuer = strings.TrimSuffix(d.Text("issuer"), "/") == strings.TrimSuffix(other, "/") &&
			d.Text("authorization_endpoint") != "" && d.Text("token_endpoint") != ""
	}
	auth.Slowest, auth.TooSlow = slowest, tooSlow // the speed counts for Claude as well
}

// publishes says that the server names a sign-in for this endpoint. A bare 403 is then a wrong way to ask for it.
func (a *audit) publishes(ctx context.Context) bool {
	d := a.document(ctx, wellKnown(a.facts.Endpoint, "oauth-protected-resource"))
	return len(d.List("authorization_servers")) > 0 && !ofAnotherEndpoint(d, a.facts.Endpoint)
}

const maxIssuers = 3

// ofAnotherEndpoint says that the metadata at the root of the host names another path. One host may serve several servers, and only some need a sign-in.
func ofAnotherEndpoint(d check.Document, endpoint string) bool {
	at, errAt := url.Parse(d.URL)
	named, errNamed := url.Parse(d.Text("resource"))
	own, errOwn := url.Parse(endpoint)
	if errAt != nil || errNamed != nil || errOwn != nil || at.Path != "/.well-known/oauth-protected-resource" || named.Host != own.Host {
		return false
	}
	path := strings.Trim(named.Path, "/")
	return path != "" && path != strings.Trim(own.Path, "/")
}

// maxDocument is far above a real one. Many small fields need ten times as much memory as text.
const maxDocument = 256 << 10

// issuer reads the metadata of an authorization server.
func (a *audit) issuer(ctx context.Context, address string) check.Document {
	places := append(wellKnown(address, "oauth-authorization-server"), wellKnown(address, "openid-configuration")...)
	if u, err := url.Parse(address); err == nil && len(places) == 4 && strings.Trim(u.Path, "/") != "" {
		places = []string{places[0], places[2], strings.TrimSuffix(address, "/") + "/.well-known/openid-configuration"}
	}
	return a.document(ctx, places)
}

// wellKnown returns the addresses of a metadata document: with the path inserted, then at the root.
func wellKnown(address, name string) []string {
	u, err := url.Parse(address)
	if err != nil || u.Host == "" {
		return nil
	}
	root := u.Scheme + "://" + u.Host + "/.well-known/" + name
	path := strings.TrimSuffix(u.EscapedPath(), "/")
	if path == "" {
		return []string{root}
	}
	return []string{root + path, root}
}

// document reads the first of several addresses that serves a JSON object. Without a connection nobody knows whether there is one,
// but a host that does not exist has none.
func (a *audit) document(ctx context.Context, addresses []string) check.Document {
	out := check.Document{Problem: "metadata_missing"}
	auth := &a.facts.Auth
	silent := ""
	for i, address := range addresses {
		if i == 0 {
			out.URL = address
		}
		answer, err := a.c.fetch(ctx, http.MethodGet, address, nil, http.Header{"Accept": {"application/json"}})
		if err != nil {
			if certificateError(err) != "" {
				return check.Document{URL: address, Problem: "metadata_certificate"}
			}
			if unknown, ok := errors.AsType[*net.DNSError](err); ok && unknown.IsNotFound {
				continue
			}
			why := reason(ctx, err)
			if why == "timeout" {
				auth.TooSlow = address
			}
			if why == "no_answer" {
				silent = address
				continue
			}
			return check.Document{URL: address, Reason: why}
		}
		auth.Slowest = max(auth.Slowest, answer.took)
		if answer.status != http.StatusOK {
			continue
		}
		if len(answer.body) > maxDocument {
			return check.Document{URL: address, Reason: "too_large"}
		}
		var fields map[string]json.RawMessage
		if check.Unmarshal(answer.body, &fields) == nil && fields != nil {
			return check.Document{URL: address, Fields: fields}
		}
		out.URL, out.Problem = address, "metadata_not_json"
	}
	if silent != "" && out.Problem == "metadata_missing" {
		return check.Document{URL: silent, Reason: "no_answer"}
	}
	return out
}
