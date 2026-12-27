package collect

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// TestManyDataLines sends one event of many lines. Its limit is generous; joining the lines one by one would copy 300 GB.
func TestManyDataLines(t *testing.T) {
	const lines = 700_000
	stream := strings.Repeat("data:a\n", lines) + "\n"
	done := make(chan int, 1)
	go func() {
		length := 0
		_ = events(strings.NewReader(stream), 1<<23, func(_, data string) bool { length = len(data); return true })
		done <- length
	}()
	select {
	case length := <-done:
		if length != 2*lines-1 {
			t.Errorf("%d bytes", length)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("not ready after 10 seconds")
	}
}

func TestCutStream(t *testing.T) {
	for _, stream := range []string{"data: a\n\ndata: b\n\n", "data: aaaaaaaaaaaaaaaaaaaaaaaa"} {
		if err := events(strings.NewReader(stream), 12, func(string, string) bool { return true }); !errors.Is(err, ErrTooLarge) {
			t.Errorf("%q: %v", stream, err)
		}
	}
	if err := events(strings.NewReader("data: a\n\n"), 9, func(string, string) bool { return true }); err != nil {
		t.Errorf("a stream of exactly the limit: %v", err)
	}
}

func TestLargeLists(t *testing.T) {
	page := func(tools int, cursor string) string {
		one := `{"name":"a","description":"` + strings.Repeat("a", 1000) + `"},`
		return `{"nextCursor":"` + cursor + `","tools":[` + strings.TrimSuffix(strings.Repeat(one, tools), ",") + `]}`
	}
	server := func(list func(int) string, stream bool) http.Handler {
		n := 0
		return http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			body, _ := io.ReadAll(r.Body)
			if stream && strings.Contains(string(body), `"tools/list"`) {
				var m struct {
					ID int `json:"id"`
				}
				_ = json.Unmarshal(body, &m)
				rw.Header().Set("Content-Type", "text/event-stream")
				_, _ = fmt.Fprintf(rw, "data: {\"jsonrpc\":\"2.0\",\"id\":%d,\"result\":%s}\n\n", m.ID, list(0))
				return
			}
			n++
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			raw(map[string]string{"initialize": hello, "tools/list": list(n)}).ServeHTTP(rw, r)
		})
	}
	for name, stream := range map[string]bool{"JSON": false, "events": true} {
		w := newWorld(t)
		w.hosts["mcp.lens.dev"] = server(func(int) string { return page(6000, "") }, stream)
		r := w.run(Input{Endpoint: endpoint})
		for _, code := range []string{"speaks_mcp", "has_tools", "tokens_total", "speed", "changes_need_login"} {
			if f := find(r, code); f.Result != check.NotTested || f.Reason != "too_large" {
				t.Errorf("%s, %s: %s %s %s", name, code, f.Result, f.Problem, f.Reason)
			}
		}
	}

	w := newWorld(t)
	w.hosts["mcp.lens.dev"] = server(func(n int) string { return page(1000, fmt.Sprint(n)) }, false)
	r := w.run(Input{Endpoint: endpoint})
	if n := len(r.Facts.Tools); n > check.MaxTools || !r.Facts.MoreTools {
		t.Errorf("%d tools, more is %v", n, r.Facts.MoreTools)
	}
	expect(t, r, "speaks_mcp", check.Pass, "")
}

// TestSilentStream covers a server that takes the GET of the old transport and never answers it.
func TestSilentStream(t *testing.T) {
	for name, start := range map[string]bool{"no headers": false, "no event": true} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.URL.Path != "/mcp" {
					rw.WriteHeader(http.StatusNotFound)
					return
				}
				if start {
					rw.Header().Set("Content-Type", "text/event-stream")
					rw.WriteHeader(http.StatusOK)
					_ = http.NewResponseController(rw).Flush()
				}
				<-r.Context().Done()
			})
			opts := w.options()
			opts.limits = defaultLimits
			opts.limits.request = 500 * time.Millisecond
			start := time.Now()
			expect(t, w.runWith(Input{Endpoint: endpoint}, opts), "speaks_mcp", check.Fix, "not_mcp")
			if took := time.Since(start); took > 20*time.Second {
				t.Errorf("took %s", took)
			}
		})
	}
}

func TestRedirectCarriesNoKeys(t *testing.T) {
	w := newWorld(t)
	seen := map[string]http.Header{}
	w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/mcp" {
			http.Redirect(rw, r, "/same", http.StatusTemporaryRedirect)
			return
		}
		seen["same"] = r.Header
		http.Redirect(rw, r, "https://other.lens.dev/", http.StatusTemporaryRedirect)
	})
	w.hosts["other.lens.dev"] = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { seen["other"] = r.Header })
	c := newClient(w.options(), false)
	defer c.close()
	if _, err := c.fetch(context.Background(), http.MethodPost, endpoint+"?api_key=hunter2", nil, http.Header{"Mcp-Session-Id": {"s"}}); err != nil {
		t.Fatal(err)
	}
	if seen["same"].Get("Mcp-Session-Id") != "s" || seen["other"] == nil || seen["other"].Get("Mcp-Session-Id") != "" {
		t.Errorf("session: %v", seen)
	}
	if seen["same"].Get("Referer")+seen["other"].Get("Referer") != "" {
		t.Errorf("Referer: %v", seen)
	}
}

func TestPastedListBehindFirewall(t *testing.T) {
	w := newWorld(t)
	w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
		rw.Header().Set("Cf-Mitigated", "challenge")
		rw.WriteHeader(http.StatusForbidden)
	})
	r := w.run(Input{Endpoint: endpoint, ToolList: []byte(`[{"name":"delete_table","annotations":{"destructiveHint":true}}]`)})
	expect(t, r, "has_tools", check.Pass, "")
	expect(t, r, "changes_need_login", check.NotTested, "firewall")
}

// TestNamedPackages covers names that come from the files of a repository.
func TestNamedPackages(t *testing.T) {
	w := newWorld(t)
	shops(t, w)
	api, files := http.NewServeMux(), http.NewServeMux()
	for _, name := range []string{"guess", "declared", "mixed"} {
		api.Handle("/repos/lens/"+name, text(`{}`))
	}
	w.hosts["api.github.com"], w.hosts["raw.githubusercontent.com"] = api, files
	files.Handle("/lens/guess/HEAD/package.json", text(`{"name":"@lens/server"}`))
	files.Handle("/lens/declared/HEAD/server.json", text(`{"packages":[{"registryType":"npm","identifier":"gone","version":"1.0.0"}]}`))
	files.Handle("/lens/declared/HEAD/package.json", text(`{"name":"@lens/server"}`))
	files.Handle("/lens/mixed/HEAD/server.json", text(`{"packages":[{"registryType":"npm","identifier":"@lens/server"}]}`))

	r := w.run(Input{Repository: "https://github.com/lens/guess"})
	for _, code := range []string{"package_found", "known_holes", "install_script"} {
		expect(t, r, code, check.NotTested, "other_package")
	}
	expect(t, r, "secrets_in_files", check.NotTested, "no_bundle")
	if w.count("osv.dev") != 0 || w.count("lens.tgz") != 0 {
		t.Error("the package of somebody else was read")
	}
	expect(t, w.run(Input{Repository: "https://github.com/lens/declared"}), "package_found", check.Fix, "package_not_found")
	r = w.run(Input{Repository: "https://github.com/lens/mixed"})
	expect(t, r, "package_found", check.Pass, "")
	expect(t, r, "package_repo", check.Improve, "package_names_other")
}

// TestTinyValues covers a list that is small as text and would take hundreds of megabytes when it is decoded.
func TestTinyValues(t *testing.T) {
	tool := `{"name":"b","inputSchema":{"enum":[` + strings.Repeat("0,", check.MaxToolValues) + `0]}}`
	half := `{"name":"a%d","inputSchema":{"enum":[` + strings.Repeat("0,", check.MaxToolValues*2/3) + `0]}}`
	serve := func(pages ...string) check.Facts {
		w, n := newWorld(t), 0
		w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			page := pages[n%len(pages)]
			body, _ := io.ReadAll(r.Body)
			if strings.Contains(string(body), `"tools/list"`) {
				n++
			}
			r.Body = io.NopCloser(strings.NewReader(string(body)))
			raw(map[string]string{"initialize": hello, "tools/list": `{"nextCursor":"` + fmt.Sprint(n) + `","tools":[` + page + `]}`}).ServeHTTP(rw, r)
		})
		return w.run(Input{Endpoint: endpoint}).Facts
	}
	if f := serve(tool); f.Server.Listed || f.Server.ListReason != "too_large" || f.Tools != nil {
		t.Errorf("one tool: %+v, %d tools", f.Server, len(f.Tools))
	}
	if f := serve(`{"name":"a"}`, tool); len(f.Tools) != 1 || !f.MoreTools {
		t.Errorf("on the second page: %d tools, more is %v", len(f.Tools), f.MoreTools)
	}
	if f := serve(fmt.Sprintf(half, 1), fmt.Sprintf(half, 2), fmt.Sprintf(half, 3)); len(f.Tools) != 2 || !f.MoreTools {
		t.Errorf("over several pages: %d tools, more is %v", len(f.Tools), f.MoreTools)
	}
	w := newWorld(t)
	if f := w.run(Input{Package: "npm:nothing", ToolList: []byte("[" + tool + "]")}).Facts; f.ToolsReason != "too_large" {
		t.Errorf("a pasted list: %q", f.ToolsReason)
	}
}

// TestLargePrompts gives pages without an end, each with one prompt and a lot in it.
func TestLargePrompts(t *testing.T) {
	const page = 1 << 20
	asked := 0
	srv := httptestPlain(t, http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		if strings.Contains(string(body), `"prompts/list"`) {
			asked++
		}
		raw(map[string]string{"initialize": strings.Replace(hello, `"capabilities":{`, `"capabilities":{"prompts":{}`, 1), "tools/list": `{"tools":[]}`,
			"prompts/list": fmt.Sprintf(`{"nextCursor":"%d","prompts":[{"name":"%s"}]}`, asked, strings.Repeat("a", page))}).ServeHTTP(rw, replay(r, body))
	}))
	r, err := Run(t.Context(), Input{Endpoint: srv}, Options{AllowLocal: true, Offline: true, Prompts: true}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if asked == 0 || asked > 5 || len(r.Facts.Prompts) == 0 {
		t.Errorf("%d pages, %d prompts", asked, len(r.Facts.Prompts))
	}
}

func replay(r *http.Request, body []byte) *http.Request {
	r.Body = io.NopCloser(strings.NewReader(string(body)))
	return r
}

// TestSmallValues sends answers whose many tiny values would need far more memory than their text.
func TestSmallValues(t *testing.T) {
	const values = 2_000_000
	batch := []byte("[" + `{"jsonrpc":"2.0","id":1,"result":{}}` + strings.Repeat(",1", values) + "]")
	server := []byte(`{"packages":[` + strings.Repeat("{},", values/2) + `{}],"remotes":[{"url":"https://mcp.lens.dev"}]}`)
	icon := []byte("<svg" + strings.Repeat(" a", values) + ">")
	var tag strings.Builder
	tag.WriteString("<a")
	for i := range values / 4 {
		fmt.Fprintf(&tag, " a%d", i)
	}
	most := map[string]int64{"an icon": 16 << 20, "a tag with many attributes": 64 << 20, "server.json": 1 << 20, "a batch": 1 << 20}
	for name, read := range map[string]func(){
		"a batch": func() {
			if _, _, ok := parseMessage(batch); !ok {
				t.Error("the first answer was not read")
			}
		},
		"an icon":                    func() { picture(icon) },
		"a tag with many attributes": func() { _, _, _ = visibleText([]byte(tag.String())) },
		"server.json":                func() { names(map[string][]byte{"server.json": server}); remoteAddress(server) },
	} {
		if result := testing.Benchmark(func(b *testing.B) {
			for range b.N {
				read()
			}
		}); result.AllocedBytesPerOp() > most[name] {
			t.Errorf("%s takes %d MB", name, result.AllocedBytesPerOp()>>20)
		}
	}
	w := newWorld(t)
	w.hosts["mcp.lens.dev"] = raw(map[string]string{"initialize": `{"icons":[` + strings.Repeat("{},", values/2) + `{}],` + hello[1:]})
	expect(t, w.run(Input{Endpoint: endpoint}), "speaks_mcp", check.Fix, "no_answer")
}

// TestSmallValuesOfAnInterface is the same for the page that a tool shows.
func TestSmallValuesOfAnInterface(t *testing.T) {
	w := newWorld(t)
	w.hosts["mcp.lens.dev"] = raw(map[string]string{"initialize": hello, "tools/list": `{"tools":[{"name":"a","_meta":{"ui":{"resourceUri":"ui://a"}}}]}`,
		"resources/read": `{"contents":[` + strings.Repeat("{},", check.MaxToolValues) + `{}]}`})
	if ui := w.run(Input{Endpoint: endpoint}).Facts.UI; len(ui) != 1 || ui[0].Reason != "too_large" {
		t.Errorf("%+v", ui)
	}
}

// TestNoAddressOfOurs lets connections fail in the ways whose errors of Go name our own address or the server that resolves names.
func TestNoAddressOfOurs(t *testing.T) {
	ours := &net.TCPAddr{IP: net.IP{172, 18, 0, 5}, Port: 4444}
	for want, fails := range map[string]error{
		"no such host":             &net.OpError{Op: "dial", Net: "tcp", Err: &net.DNSError{Err: "no such host", Name: "mcp.lens.dev", Server: "172.18.0.11:53", IsNotFound: true}},
		"cannot be looked up":      &net.DNSError{Err: "read udp 172.18.0.5:4444->172.18.0.11:53: i/o timeout", Name: "mcp.lens.dev", Server: "172.18.0.11:53"},
		"connection reset by peer": &net.OpError{Op: "read", Net: "tcp", Source: ours, Addr: ours, Err: os.NewSyscallError("read", syscall.ECONNRESET)},
	} {
		w := newWorld(t)
		opts := w.options()
		opts.Dial = func(context.Context, string, string) (net.Conn, error) { return nil, fails }
		r := w.runWith(Input{Endpoint: endpoint}, opts)
		if seen := fmt.Sprint(find(r, "speaks_mcp").Seen); !strings.Contains(seen, want) || strings.Contains(fmt.Sprint(r.Findings), "172.18.") {
			t.Errorf("%s: %s", want, seen)
		}
	}
}

// TestPageWithALargeTag has a privacy policy behind a large script or picture, which must not be judged by the part before it.
func TestPageWithALargeTag(t *testing.T) {
	const policy = "<p>We keep nothing.</p>"
	for name, page := range map[string]string{
		"a script":  "<html><script>" + strings.Repeat("var a=1;\n", 130_000) + "</script><body>" + policy + "</body></html>",
		"a style":   "<html><style>" + strings.Repeat("a{top:0}\n", 130_000) + "</style><body>" + policy + "</body></html>",
		"a picture": "<p>" + strings.Repeat("We collect nothing. ", 50) + "</p><img src='data:image/png;base64," + strings.Repeat("A", 1_100_000) + "'>" + policy,
	} {
		w := newWorld(t)
		w.hosts["big.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) {
			rw.Header().Set("Content-Type", "text/html")
			_, _ = io.WriteString(rw, page)
		})
		r := w.run(Input{Endpoint: endpoint, Listing: check.Listing{Privacy: "https://big.lens.dev/"}})
		if p := r.Facts.Privacy; p.Status != http.StatusOK || p.Reason != "too_large" && !strings.Contains(p.Text, "We keep nothing.") {
			t.Errorf("%s: status %d, reason %q, %d characters of text", name, p.Status, p.Reason, len(p.Text))
		}
	}
}

// Whoever types the address of the old transport, which is switched off, sees what it answers.
func TestOldAddressThatIsGone(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		w.WriteHeader(http.StatusGone)
	}))
	defer srv.Close()
	r, err := Run(t.Context(), Input{Endpoint: srv.URL + "/sse"}, Options{AllowLocal: true, Offline: true}, nil)
	if err != nil || !strings.Contains(r.Facts.Server.Problem, "a GET request gets HTTP status 410") {
		t.Errorf("%v %+v", err, r.Facts.Server)
	}
}

// The raw error of a broken connection names our own address.
func TestOldAddressThatBreaksOff(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			w.WriteHeader(http.StatusMethodNotAllowed)
			return
		}
		panic(http.ErrAbortHandler)
	}))
	defer srv.Close()
	r, err := Run(t.Context(), Input{Endpoint: srv.URL + "/sse?key=of-the-person"}, Options{AllowLocal: true, Offline: true}, nil)
	if p := r.Facts.Server.Problem; err != nil || p == "" || strings.Contains(p, "127.0.0.1") || strings.Contains(p, "of-the-person") {
		t.Errorf("%v %q", err, p)
	}
}
