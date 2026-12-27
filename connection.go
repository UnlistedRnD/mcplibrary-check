package check

import (
	"fmt"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"time"

	"golang.org/x/net/publicsuffix"

	"github.com/UnlistedRnD/mcplibrary-check/guard"
)

var connectionChecks = []entry{
	{"public_https", ServerPart, publicHTTPS},
	{"certificate", ServerPart, certificate},
	{"speaks_mcp", ServerPart, speaksMCP},
	{"streamable_http", ServerPart, streamableHTTP},
	{"protocol_age", ServerPart, protocolAge},
	{"origin", ServerPart, origin},
	{"not_blocked", ServerPart, notBlocked},
	{"client_name", ServerPart, clientName},
	{"bad_request", ServerPart, badRequest},
	{"speed", ServerPart, speed},
	{"same_domain", PapersPart, sameDomain},
}

// remote returns the reason why nothing is known about the remote server, or an empty string.
func (f *Facts) remote() string {
	if f.Endpoint == "" {
		return "local_server"
	}
	return f.Server.Reason
}

var tunnels = []string{"ngrok.io", "ngrok.app", "ngrok.dev", "ngrok-free.app", "ngrok-free.dev", "trycloudflare.com", "loca.lt",
	"localtunnel.me", "serveo.net", "localhost.run", "lhr.life", "pinggy.link", "pinggy.io", "devtunnels.ms", "tunnelmole.net", "bore.pub", "zrok.io"}

var localEndings = []string{"localhost", "local", "localdomain", "internal", "intranet", "lan", "home", "corp", "test", "invalid", "example"}

var testNames = []string{"test", "testing", "staging", "stage", "dev", "preview", "sandbox", "qa", "demo"}

func under(host string, domains []string) bool {
	return slices.ContainsFunc(domains, func(d string) bool { return host == d || strings.HasSuffix(host, "."+d) })
}

func publicHTTPS(f *Facts) outcome {
	if f.Endpoint == "" {
		return skip("local_server")
	}
	u, err := url.Parse(f.Endpoint)
	if err != nil || u.Hostname() == "" {
		return fail("address_invalid")
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	ip, notIP := netip.ParseAddr(host)
	first, _, _ := strings.Cut(host, ".")
	switch {
	case under(host, localEndings), notIP != nil && !strings.Contains(host, "."), notIP == nil && !guard.Public(ip), f.Server.Private:
		return fail("address_private", host)
	case under(host, tunnels):
		return fail("address_tunnel", host)
	case u.Scheme != "https":
		return fail("address_not_https", u.Scheme+"://"+u.Host)
	case notIP == nil:
		return advise("address_is_ip", host)
	case slices.ContainsFunc(strings.Split(first, "-"), func(w string) bool { return slices.Contains(testNames, w) }):
		return look("address_test_name", host)
	}
	return pass(u.Scheme + "://" + u.Host)
}

func certificate(f *Facts) outcome {
	switch {
	case f.Endpoint != "" && f.Server.CertificateError != "":
		return fail("certificate_refused", f.Server.CertificateError)
	case f.remote() != "":
		return skip(f.remote())
	case !f.Server.Secure:
		return skip("no_https")
	}
	return pass()
}

func speaksMCP(f *Facts) outcome {
	s := f.Server
	switch {
	case f.Endpoint != "" && s.CertificateError != "":
		return skip("no_connection")
	case f.Endpoint != "" && s.Reason == "no_connection":
		return fail("no_answer", s.Problem)
	case f.Endpoint != "" && s.Reason == "redirects_away":
		return fail("redirects_away", s.Problem)
	case f.remote() != "":
		return skip(f.remote())
	case s.Listed:
		return pass(serverLabel(s))
	case s.Firewall != "":
		return skip("firewall")
	case f.Auth.Asked:
		return skip("sign_in_needed")
	case s.ListReason != "":
		return skip(s.ListReason)
	case s.Speaks:
		return fail("tools_not_listed", s.Problem)
	case s.Failed:
		return fail("tools_not_listed", s.Problem)
	case f.refused():
		return skip("access_refused")
	}
	seen := []string{fmt.Sprintf("HTTP status %d", s.Status)}
	if s.Problem != "" {
		seen = append(seen, s.Problem)
	}
	return fail("not_mcp", seen...)
}

func serverLabel(s Server) string {
	return strings.TrimSpace(s.Name + " " + s.Version)
}

// unlisted returns the reason why a server without a sign-in did not show its tools.
func (f *Facts) unlisted() string {
	switch {
	case f.Server.Firewall != "":
		return "firewall"
	case f.Server.ListReason != "":
		return f.Server.ListReason
	case f.Server.Speaks:
		return "not_measured"
	}
	return f.Server.silent()
}

// refused says that the server answered 403 and did not ask for a sign-in.
func (f *Facts) refused() bool {
	return f.Server.Status == http.StatusForbidden && !f.Server.Speaks && !f.Auth.Asked
}

// silent returns the reason why a server that asked for no sign-in did not talk to us.
func (s Server) silent() string {
	switch {
	case s.Firewall != "":
		return "firewall"
	case s.Status == http.StatusForbidden:
		return "access_refused"
	case s.Failed:
		return "not_measured"
	}
	return "no_mcp"
}

// spoken returns the reason why a check that needs a working handshake cannot run.
func (f *Facts) spoken() string {
	switch {
	case f.remote() != "":
		return f.remote()
	case f.Server.Speaks:
		return ""
	case f.Auth.Asked:
		return "sign_in_needed"
	}
	return f.Server.silent()
}

func streamableHTTP(f *Facts) outcome {
	if r := f.spoken(); r != "" {
		return skip(r)
	}
	if f.Server.OldTransport {
		return fail("only_sse")
	}
	return pass()
}

func protocolAge(f *Facts) outcome {
	if r := f.spoken(); r != "" {
		return skip(r)
	}
	var day time.Time
	for _, v := range f.Server.Versions {
		if d, err := time.Parse(time.DateOnly, v); err == nil && d.After(day) {
			day = d
		}
	}
	if day.IsZero() {
		return fail("version_unknown", f.Server.Versions...)
	}
	newest := day.Format(time.DateOnly)
	if day.Before(f.Now.AddDate(0, -18, 0)) {
		return fail("version_old", newest)
	}
	return pass(newest)
}

func (f *Facts) probe(p Probe, problem string) outcome {
	switch {
	case f.remote() != "":
		return skip(f.remote())
	case !p.Done && f.Auth.Asked:
		return skip("sign_in_needed")
	case !p.Done && f.Server.Speaks:
		return skip("not_measured")
	case !p.Done:
		return skip(f.Server.silent())
	case !p.OK:
		return fail(problem, p.Seen)
	}
	return pass()
}

func origin(f *Facts) outcome { return f.probe(f.Server.Origin, "origin_refused") }

func clientName(f *Facts) outcome { return f.probe(f.Server.OtherClient, "tools_differ") }

func badRequest(f *Facts) outcome { return f.probe(f.Server.UnknownMethod, "no_proper_error") }

// notBlocked only knows how we were treated. A server may let the published addresses of the assistants in and nobody else, so its level is look.
func notBlocked(f *Facts) outcome {
	if r := f.remote(); r != "" {
		return skip(r)
	}
	if f.Server.Firewall != "" {
		return fail("firewall", fmt.Sprintf("%s, HTTP status %d", f.Server.Firewall, f.Server.Status))
	}
	if f.refused() {
		return fail("firewall", "HTTP status 403")
	}
	return pass()
}

func speed(f *Facts) outcome {
	switch {
	case f.spoken() != "":
		return skip(f.spoken())
	case !f.Server.Listed && f.Auth.Asked:
		return skip("sign_in_needed")
	case !f.Server.Listed:
		return skip(f.unlisted())
	}
	seen := fmt.Sprintf("%.1f seconds", f.Server.Took.Seconds())
	if f.Server.Took >= 3*time.Second {
		return fail("slow", seen)
	}
	return pass(seen)
}

func sameDomain(f *Facts) outcome {
	if f.Endpoint == "" {
		return skip("local_server")
	}
	server := domain(f.Endpoint)
	var others []string
	for _, a := range []string{f.Listing.Website, f.Listing.Privacy, f.Listing.Support, f.Listing.Documentation} {
		d := domain(a)
		if d == "" || d == "github.com" {
			continue
		}
		if d == server {
			return pass(server)
		}
		others = append(others, d)
	}
	if server == "" || others == nil {
		return skip("needs_address")
	}
	slices.Sort(others)
	return fail("other_domain", append([]string{server}, slices.Compact(others)...)...)
}

// domain returns the registered domain of a web address, or an empty string.
func domain(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return ""
	}
	return RegisteredDomain(u.Hostname())
}

// RegisteredDomain returns the part of a host that somebody registered, or the host itself if it has none.
func RegisteredDomain(host string) string {
	host = strings.TrimSuffix(strings.ToLower(host), ".")
	if d, err := publicsuffix.EffectiveTLDPlusOne(host); err == nil {
		return d
	}
	return host
}
