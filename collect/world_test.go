package collect

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/modelcontextprotocol/go-sdk/mcp"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/guard"
)

// world is a small internet on this computer: every host name leads to one test server with a certificate for it.
type world struct {
	t       testing.TB
	hosts   map[string]http.Handler
	private map[string]string
	server  *httptest.Server
	roots   *x509.CertPool

	mu   sync.Mutex
	seen []string
}

func newWorld(t testing.TB) *world {
	w := &world{t: t, hosts: map[string]http.Handler{}, private: map[string]string{}, roots: x509.NewCertPool()}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	// The roots are ready before the first client reads them; only hosts named unknown sign for themselves.
	root := &x509.Certificate{SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "root of the tests"}, NotBefore: time.Now().Add(-time.Hour),
		NotAfter: time.Now().Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, root, root, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	if root, err = x509.ParseCertificate(der); err != nil {
		t.Fatal(err)
	}
	w.roots.AddCert(root)
	certificate := func(host string) (*tls.Certificate, error) {
		from, to := time.Now().Add(-time.Hour), time.Now().Add(time.Hour)
		if strings.HasPrefix(host, "expired.") {
			to = from.Add(time.Minute)
		}
		template := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: from, NotAfter: to, DNSNames: []string{strings.Replace(host, "wrong.", "other.", 1)}}
		parent := root
		if strings.HasPrefix(host, "unknown.") {
			parent = template
		}
		der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), key)
		if err != nil {
			return nil, err
		}
		return &tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
	}
	w.server = httptest.NewUnstartedServer(http.HandlerFunc(w.serve))
	w.server.Config.ErrorLog = log.New(io.Discard, "", 0)
	made := map[string]*tls.Certificate{}
	var mu sync.Mutex
	w.server.TLS = &tls.Config{GetCertificate: func(h *tls.ClientHelloInfo) (*tls.Certificate, error) {
		mu.Lock()
		defer mu.Unlock()
		if made[h.ServerName] == nil {
			c, err := certificate(h.ServerName)
			if err != nil {
				return nil, err
			}
			made[h.ServerName] = c
		}
		return made[h.ServerName], nil
	}}
	w.server.StartTLS()
	t.Cleanup(w.server.Close)
	return w
}

func (w *world) serve(rw http.ResponseWriter, r *http.Request) {
	body, _ := io.ReadAll(r.Body)
	_ = r.Body.Close()
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	line := r.Method + " " + r.Host + r.URL.Path
	var m struct {
		Method string `json:"method"`
	}
	if json.Unmarshal(body, &m) == nil && m.Method != "" {
		line += " " + m.Method
	}
	w.mu.Lock()
	w.seen = append(w.seen, line)
	w.mu.Unlock()
	if m.Method == "tools/call" || strings.Contains(string(body), "tools/call") {
		w.t.Errorf("a tool was called: %s %s", line, body)
	}
	if r.Header.Get("User-Agent") != UserAgent {
		w.t.Errorf("%s came from %q", line, r.Header.Get("User-Agent"))
	}
	h := w.hosts[r.Host]
	if h == nil {
		http.NotFound(rw, r)
		return
	}
	h.ServeHTTP(rw, r)
}

// dial leads known hosts to the test server and all others through the real guard.
func (w *world) dial(ctx context.Context, network, address string) (net.Conn, error) {
	host, _, _ := net.SplitHostPort(address)
	if w.hosts[host] != nil {
		return new(net.Dialer).DialContext(ctx, network, w.server.Listener.Addr().String())
	}
	if ip, ok := w.private[host]; ok {
		return guard.Dialer{Resolver: fixed(ip)}.DialContext(ctx, network, address)
	}
	return nil, &net.DNSError{Err: "no such host", Name: host, IsNotFound: true}
}

type fixed string

func (f fixed) LookupNetIP(context.Context, string, string) ([]netip.Addr, error) {
	return []netip.Addr{netip.MustParseAddr(string(f))}, nil
}

func (w *world) options() Options {
	return Options{Dial: w.dial, rootCAs: w.roots}
}

func (w *world) run(in Input) Report {
	w.t.Helper()
	return w.runWith(in, w.options())
}

func (w *world) runWith(in Input, opts Options) Report {
	w.t.Helper()
	var streamed []string
	r, err := Run(w.t.Context(), in, opts, func(f check.Finding) { streamed = append(streamed, f.Code) })
	if err != nil {
		w.t.Fatal(err)
	}
	if len(streamed) != 72 || len(r.Findings) != 72 {
		w.t.Errorf("%d findings streamed, %d returned, want 72", len(streamed), len(r.Findings))
	}
	return r
}

func (w *world) count(part string) int {
	w.mu.Lock()
	defer w.mu.Unlock()
	n := 0
	for _, s := range w.seen {
		if strings.Contains(s, part) {
			n++
		}
	}
	return n
}

func find(r Report, code string) check.Finding {
	return r.Findings[slices.IndexFunc(r.Findings, func(f check.Finding) bool { return f.Code == code })]
}

func expect(t testing.TB, r Report, code string, want check.Result, detail string) {
	t.Helper()
	if f := find(r, code); f.Result != want || f.Problem+f.Reason != detail {
		t.Errorf("%s: got %s %q %q %q, want %s %q", code, f.Result, f.Problem, f.Reason, f.Seen, want, detail)
	}
}

func text(s string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) { _, _ = io.WriteString(w, s) })
}

func page(s string) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = io.WriteString(w, s)
	})
}

// newServer builds a server with the official SDK. Its tools fail the test when they are called.
func newServer(t testing.TB, versions ...string) *mcp.Server {
	s := mcp.NewServer(&mcp.Implementation{Name: "lens", Title: "Postgres Lens", Version: "2.1.0"},
		&mcp.ServerOptions{Instructions: "Ask questions about a database.", SupportedProtocolVersions: versions, PageSize: 2})
	yes, no := true, false
	for _, name := range []string{"list_tables", "run_query", "explain_query"} {
		s.AddTool(&mcp.Tool{Name: name, Title: "Tool " + name, Description: "Reads from the database and returns the rows.",
			Annotations: &mcp.ToolAnnotations{ReadOnlyHint: yes, DestructiveHint: &no, OpenWorldHint: &no},
			InputSchema: json.RawMessage(`{"type": "object", "required": ["sql"], "properties": {"sql": {"type": "string", "description": "The query"}}}`),
			Meta:        mcp.Meta{"ui": map[string]any{"resourceUri": "ui://lens/table"}},
		}, func(context.Context, *mcp.CallToolRequest) (*mcp.CallToolResult, error) {
			t.Error("a tool was called")
			return &mcp.CallToolResult{}, nil
		})
	}
	s.AddResource(&mcp.Resource{URI: "ui://lens/table", Name: "table", MIMEType: "text/html;profile=mcp-app"},
		func(context.Context, *mcp.ReadResourceRequest) (*mcp.ReadResourceResult, error) {
			return &mcp.ReadResourceResult{Contents: []*mcp.ResourceContents{{URI: "ui://lens/table", MIMEType: "text/html;profile=mcp-app", Text: "<p>",
				Meta: mcp.Meta{"ui": map[string]any{"csp": map[string]any{"connectDomains": []string{}}}}}}}, nil
		})
	return s
}

func streamable(s *mcp.Server, stateless, plain bool) http.Handler {
	return mcp.NewStreamableHTTPHandler(func(*http.Request) *mcp.Server { return s },
		&mcp.StreamableHTTPOptions{Stateless: stateless, JSONResponse: plain, DisableLocalhostProtection: true})
}
