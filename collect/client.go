package collect

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"slices"
	"strings"
	"sync/atomic"
	"time"

	"golang.org/x/net/idna"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/guard"
)

// UserAgent is how every request names itself. A server refuses it by the name MCPLibraryAudit in its robots.txt.
const UserAgent = "MCPLibraryAudit/1.0 (+https://www.mcplibrary.io/en/audit)"

type limits struct {
	request   time.Duration
	audit     time.Duration
	requests  int32
	redirects int
	body      int64
}

var defaultLimits = limits{request: 10 * time.Second, audit: time.Minute, requests: 40, redirects: 5, body: 5 << 20}

// ErrTooLarge means that an answer or what is packed in it is larger than is read.
var ErrTooLarge = errors.New("the answer is too large")

var (
	errScheme   = errors.New("the address does not use HTTPS")
	errPort     = errors.New("only the ports 443 and 8443 are allowed")
	errRequests = errors.New("too many requests in one audit")
	errRedirect = errors.New("too many redirects")
	errAway     = errors.New("the address leads to another domain")
)

// client sends all requests of one audit and keeps its limits.
type client struct {
	http   *http.Client
	limits limits
	now    func() time.Time
	local  bool
	token  string // for GitHub
	// tokenRefused is told that GitHub does not accept the token.
	tokenRefused func()
	requests     atomic.Int32
	lookups      atomic.Int32 // of them at the services below
	pages        int          // of a list
}

// newClient also keeps redirects from carrying secrets away: the Referer would hold the parameters of the address, and with them a key,
// and the session and the token of GitHub belong to one host.
func newClient(opts Options, local bool) *client {
	c := &client{limits: opts.limits, now: opts.Now, local: local, token: opts.GitHubToken, tokenRefused: opts.TokenRefused}
	if c.limits == (limits{}) {
		c.limits = defaultLimits
		if opts.AccessToken != "" {
			c.limits.requests *= 2 // everything is asked with and without the sign-in
		}
		if opts.Command != nil {
			c.limits.audit = 5 * time.Minute // it may have to be downloaded first
		}
	}
	if c.pages = maxPages; opts.AllowLocal {
		// Somebody tests their own server and wants to see all of it.
		c.pages = 500
		if opts.limits == (limits{}) {
			c.limits.requests, c.limits.audit = 1000, 5*time.Minute
		}
	}
	if c.now == nil {
		c.now = time.Now
	}
	dial := opts.Dial
	if dial == nil {
		dial = guard.Dialer{AllowLoopback: local}.DialContext
	}
	c.http = &http.Client{
		Transport: gate{c, &http.Transport{
			DialContext: dial, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: opts.rootCAs, VerifyConnection: wholeChain},
			MaxConnsPerHost: 2, TLSHandshakeTimeout: c.limits.request, MaxResponseHeaderBytes: 1 << 20,
		}},
		CheckRedirect: func(r *http.Request, via []*http.Request) error {
			if len(via) > c.limits.redirects {
				return errRedirect
			}
			// Nobody may use an audit to send requests to a stranger, past the limits of that server.
			if !sameDomain(via[0].URL.Hostname(), r.URL.Hostname()) {
				return fmt.Errorf("%w: %s", errAway, r.URL.Hostname())
			}
			r.Header.Del("Referer")
			if r.URL.Host != via[0].URL.Host {
				r.Header.Del("Mcp-Session-Id")
				r.Header.Del("Authorization")
			}
			return nil
		},
	}
	return c
}

// wholeChain refuses a server that leaves out a certificate between its own and the root. macOS and Windows fetch it themselves, assistants do not.
func wholeChain(s tls.ConnectionState) error {
	sent := func(c *x509.Certificate) bool {
		return slices.ContainsFunc(s.PeerCertificates, func(p *x509.Certificate) bool {
			return bytes.Equal(p.RawSubject, c.RawSubject) && bytes.Equal(p.RawSubjectPublicKeyInfo, c.RawSubjectPublicKeyInfo)
		})
	}
	for _, chain := range s.VerifiedChains {
		if !slices.ContainsFunc(chain[:len(chain)-1], func(c *x509.Certificate) bool { return !sent(c) }) {
			return nil
		}
	}
	return &tls.CertificateVerificationError{UnverifiedCertificates: s.PeerCertificates, Err: x509.UnknownAuthorityError{Cert: s.PeerCertificates[0]}}
}

// sameDomain also lets GitHub hand out its own files, which it does from another domain.
func sameDomain(from, to string) bool {
	return check.RegisteredDomain(ascii(from)) == check.RegisteredDomain(ascii(to)) ||
		from == "github.com" && strings.HasSuffix(to, ".githubusercontent.com")
}

func ascii(host string) string {
	if a, err := idna.Lookup.ToASCII(host); err == nil {
		return a
	}
	return host
}

// services say what is known about a package. They have a limit of their own, or a server could use up all requests first and so hide
// the known holes of its package.
var services = map[string]bool{"registry.npmjs.org": true, "pypi.org": true, "api.osv.dev": true}

// gate checks every single request, also each step of a redirect.
type gate struct {
	c    *client
	next *http.Transport
}

// RoundTrip refuses addresses that are not allowed and requests above the limit.
func (g gate) RoundTrip(r *http.Request) (*http.Response, error) {
	if err := g.c.allowed(r.URL); err != nil {
		return nil, err
	}
	sent := &g.c.requests
	if services[r.URL.Hostname()] {
		sent = &g.c.lookups
	}
	if sent.Add(1) > g.c.limits.requests {
		return nil, errRequests
	}
	return g.next.RoundTrip(r)
}

func (c *client) allowed(u *url.URL) error {
	if c.local && loopback(u.Hostname()) {
		return nil
	}
	if u.Scheme != "https" {
		return errScheme
	}
	if p := u.Port(); p != "" && p != "443" && p != "8443" {
		return errPort
	}
	return nil
}

func loopback(host string) bool {
	ip, err := netip.ParseAddr(host)
	return strings.EqualFold(host, "localhost") || err == nil && ip.Unmap().IsLoopback()
}

func (c *client) close() { c.http.CloseIdleConnections() }

// send starts a request. The caller closes the body.
func (c *client) send(ctx context.Context, method, address string, body []byte, header http.Header) (*http.Response, error) {
	r, err := http.NewRequestWithContext(ctx, method, address, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	if header != nil {
		r.Header = header
	}
	r.Header.Set("User-Agent", UserAgent)
	return c.http.Do(r)
}

type answer struct {
	status int
	header http.Header
	body   []byte
	took   time.Duration
}

// fetch sends a request and reads the whole answer within the limits.
func (c *client) fetch(ctx context.Context, method, address string, body []byte, header http.Header) (answer, error) {
	ctx, cancel := context.WithTimeout(ctx, c.limits.request)
	defer cancel()
	start := c.now()
	resp, err := c.send(ctx, method, address, body, header)
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	data, err := c.read(resp.Body)
	return answer{resp.StatusCode, resp.Header, data, c.now().Sub(start)}, err
}

func (c *client) get(ctx context.Context, address string) (answer, error) {
	return c.fetch(ctx, http.MethodGet, address, nil, nil)
}

func (c *client) read(r io.Reader) ([]byte, error) {
	data, err := io.ReadAll(&capped{r, c.limits.body})
	if err != nil {
		return nil, err
	}
	return data, nil
}

// capped fails with ErrTooLarge when there is more to read than left, where io.LimitReader would look like the end.
type capped struct {
	r    io.Reader
	left int64
}

// Read reads one byte more than allowed to notice that there is more.
func (c *capped) Read(p []byte) (int, error) {
	n, err := c.r.Read(p[:min(int64(len(p)), c.left+1)])
	if int64(n) > c.left {
		n = int(c.left)
		err = ErrTooLarge
	}
	c.left -= int64(n)
	return n, err
}

// reason turns an error into the reason code of a finding. ctx is the context of the whole audit.
func reason(ctx context.Context, err error) string {
	switch {
	case errors.Is(err, guard.ErrBlocked):
		return "blocked_address"
	case errors.Is(err, errAway):
		return "redirects_away"
	case errors.Is(err, errScheme):
		return "no_https"
	case errors.Is(err, errPort):
		return "blocked_port"
	case errors.Is(err, errRequests), ctx.Err() != nil:
		return "limit"
	case errors.Is(err, ErrTooLarge):
		return "too_large"
	case errors.Is(err, context.DeadlineExceeded):
		return "timeout"
	}
	return "no_answer"
}

// certificateError returns why a certificate was refused, or an empty string.
func certificateError(err error) string {
	var refused *tls.CertificateVerificationError
	if !errors.As(err, &refused) {
		return ""
	}
	var invalid x509.CertificateInvalidError
	var unknown x509.UnknownAuthorityError
	var host x509.HostnameError
	switch {
	case errors.As(err, &invalid) && invalid.Reason == x509.Expired:
		return "expired or not valid yet"
	case errors.As(err, &unknown):
		return "not from a recognized authority, or the chain is incomplete"
	case errors.As(err, &host):
		return "made for another host name"
	}
	return refused.Err.Error()
}
