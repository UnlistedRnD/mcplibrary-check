package collect

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"errors"
	"fmt"
	"image"
	"image/png"
	"net"
	"net/http"
	"strings"
	"sync"
	"testing"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

func tarball(t testing.TB, files map[string]string) string {
	var b bytes.Buffer
	g := gzip.NewWriter(&b)
	w := tar.NewWriter(g)
	for name, body := range files {
		if err := w.WriteHeader(&tar.Header{Name: name, Mode: 0o600, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	_ = w.Close()
	_ = g.Close()
	return b.String()
}

func zipped(files map[string]string) string {
	var b bytes.Buffer
	w := zip.NewWriter(&b)
	for name, body := range files {
		f, _ := w.Create(name)
		_, _ = f.Write([]byte(body))
	}
	_ = w.Close()
	return b.String()
}

const bundle = `{"manifest_version":"0.3","name":"lens","version":"1.0.0","description":"d","author":{"name":"n"},
	"server":{"type":"node","entry_point":"i.js","mcp_config":{"command":"node"}},"privacy_policies":["https://lens.dev/privacy"]}`

// key is put together here, so that no scanner takes this file for a leak.
var key = "npm_" + "q8Zr2LmV5xTn7KpWc4JdY6hBs3GfA9uEoR1i"

// shops adds the public services with one package on each of them.
func shops(t testing.TB, w *world) {
	npm := http.NewServeMux()
	npm.Handle("/@lens/server/latest", text(`{"version":"1.2.0","license":{"type":"MIT"},"repository":{"url":"git+https://github.com/lens/server.git"},
		"bugs":{"url":"https://github.com/lens/server/issues"},"scripts":{"postinstall":"node setup.js"},"dist":{"tarball":"https://registry.npmjs.org/lens.tgz"}}`))
	npm.Handle("/@lens/server", text(`{"modified":"`+time.Now().UTC().Format(time.RFC3339)+`"}`))
	npm.Handle("/lens.tgz", text(tarball(t, map[string]string{"package/index.js": "const token = '" + key + "'", "package/manifest.json": bundle})))
	// The real registry also takes the slash of a scope as %2F.
	npm.Handle("/lens-deep/latest", text(`{"version":"1.0.0","repository":{"url":"https://github.com/lens/many","directory":"packages/deep"}}`))
	npm.Handle("/lens-home/latest", text(`{"version":"1.0.0","repository":{"url":"https://github.com/lens/many"},"homepage":"https://github.com/Lens/many/blob/main/packages/home#readme"}`))
	npm.Handle("/lens-stray/latest", text(`{"version":"1.0.0","repository":{"url":"https://github.com/lens/many"}}`))
	w.hosts["registry.npmjs.org"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		r.URL.RawPath = ""
		npm.ServeHTTP(rw, r)
	})

	pypi := http.NewServeMux()
	pypi.Handle("/pypi/lens-server/json", text(`{"info":{"version":"3.0","license_expression":"MIT","project_urls":{"Source":"https://github.com/lens/python"}},
		"urls":[{"packagetype":"sdist","url":"https://files.pythonhosted.org/lens.tar.gz","upload_time_iso_8601":"2020-01-01T00:00:00Z"}]}`))
	pypi.Handle("/pypi/lab-server/json", text(`{"info":{"version":"1.0","project_urls":{"Documentation":"https://docs.lens.dev","Source":"https://gitlab.com/lens/lab"}},"urls":[]}`))
	pypi.Handle("/pypi/own-server/json", text(`{"info":{"version":"1.0","project_urls":{"Source Code":"https://git.lens.dev/own"}},"urls":[]}`))
	pypi.Handle("/pypi/bare-server/json", text(`{"info":{"version":"1.0","project_urls":{"Documentation":"https://docs.lens.dev","Source":"https://github.com/lens"}},"urls":[]}`))
	pypi.Handle("/pypi/file-server/json", text(`{"info":{"version":"1.0","license_files":["LICENSE"]},"urls":[]}`))
	w.hosts["pypi.org"] = pypi
	w.hosts["files.pythonhosted.org"] = text(tarball(t, map[string]string{"lens-3.0/a.py": "print(1)"}))

	osv := http.NewServeMux()
	osv.Handle("/v1/query", text(`{"vulns":[{"id":"GHSA-1","summary":"Bad"},{"id":"GHSA-2","withdrawn":"2026-01-01T00:00:00Z"}]}`))
	w.hosts["api.osv.dev"] = osv

	api := http.NewServeMux()
	api.Handle("/repos/lens/server", text(`{"archived":true,"pushed_at":"`+time.Now().UTC().Format(time.RFC3339)+`","license":{"spdx_id":"MIT"}}`))
	api.Handle("/repos/lens/many", text(`{}`))
	api.Handle("/repos/lens/busy", http.HandlerFunc(func(rw http.ResponseWriter, _ *http.Request) { rw.WriteHeader(http.StatusForbidden) }))
	w.hosts["api.github.com"] = api
	raw := http.NewServeMux()
	raw.Handle("/lens/server/HEAD/package.json", text(`{"name":"@lens/server"}`))
	raw.Handle("/lens/server/HEAD/README.md", text("# Lens\nnpx @lens/server"))
	raw.Handle("/lens/server/HEAD/server.json", text(`{"name":"dev.lens/server","description":"Ask","version":"1.2.0","remotes":[{"type":"streamable-http","url":"https://{tenant}.lens.dev/mcp"},{"type":"streamable-http","url":"https://mcp.lens.dev/mcp"}]}`))
	raw.Handle("/lens/many/HEAD/README.md", text("# Many servers"))
	raw.Handle("/lens/many/HEAD/packages/deep/package.json", text(`{"name":"lens-deep"}`))
	raw.Handle("/lens/many/HEAD/packages/home/README.md", text("# Home\nnpx lens-home"))
	raw.Handle("/lens/server/HEAD/packages/x/package.json", text(`{"name":"@lens/x"}`))
	w.hosts["raw.githubusercontent.com"] = raw
}

func TestPackages(t *testing.T) {
	w := newWorld(t)
	shops(t, w)
	w.hosts["mcp.lens.dev"] = streamable(newServer(t), true, false)
	for _, in := range []Input{{Package: "@lens/server"}, {Package: "npm:@lens/server"}, {Repository: "https://github.com/lens/server"},
		{Endpoint: endpoint, Package: "@lens/server"}} {
		r := w.run(in)
		expect(t, r, "package_found", check.Pass, "")
		expect(t, r, "package_repo", check.Pass, "")
		expect(t, r, "licence", check.Pass, "")
		expect(t, r, "known_holes", check.Fix, "holes")
		expect(t, r, "install_script", check.Improve, "runs_on_install")
		expect(t, r, "secrets_in_files", check.Fix, "secret_in_file")
		expect(t, r, "manifest", check.Pass, "")
		expect(t, r, "alive", check.Improve, "archived")
		// The endpoint comes from server.json, without the address that has a variable.
		expect(t, r, "remote_needed", check.Pass, "")
		expect(t, r, "speaks_mcp", check.Pass, "")
		if n := len(find(r, "known_holes").Seen); n != 1 {
			t.Errorf("%d holes", n)
		}
		if seen := strings.Join(find(r, "secrets_in_files").Seen, ""); strings.Contains(seen, key) || !strings.Contains(seen, "index.js") {
			t.Error(seen)
		}
		if r.Requests > int(defaultLimits.requests) {
			t.Errorf("%d requests", r.Requests)
		}
	}

	r := w.run(Input{Package: "lens-server"})
	expect(t, r, "package_found", check.Pass, "")
	expect(t, r, "install_script", check.Improve, "built_on_install")
	expect(t, r, "package_repo", check.Improve, "repository_not_found")
	expect(t, r, "alive", check.Improve, "no_change")
	expect(t, r, "speaks_mcp", check.NotTested, "local_server")
	expect(t, r, "secrets_in_files", check.Pass, "")

	r = w.run(Input{Package: "pypi:lab-server"})
	expect(t, r, "package_found", check.Pass, "")
	expect(t, r, "package_repo", check.NotTested, "other_host")
	expect(t, w.run(Input{Package: "pypi:own-server"}), "package_repo", check.NotTested, "other_host")
	expect(t, w.run(Input{Package: "pypi:bare-server"}), "package_repo", check.Improve, "package_without_repository")

	// One of several packages in a repository, whose files at the top do not name it.
	expect(t, w.run(Input{Package: "lens-deep"}), "package_repo", check.Pass, "")
	expect(t, w.run(Input{Package: "lens-home"}), "package_repo", check.Pass, "")
	expect(t, w.run(Input{Package: "lens-stray"}), "package_repo", check.Improve, "repository_silent")
	expect(t, w.run(Input{Package: "pypi:file-server"}), "licence", check.Pass, "")

	r = w.run(Input{Package: "nobody"})
	expect(t, r, "package_found", check.Fix, "package_not_found")
	r = w.run(Input{Repository: "https://github.com/lens/busy"})
	expect(t, r, "alive", check.NotTested, "no_package")
	r = w.run(Input{Repository: "https://github.com/lens/server/tree/main/packages/x"})
	expect(t, r, "package_found", check.NotTested, "no_package")
}

func TestIsBundle(t *testing.T) {
	for in, want := range map[string]bool{
		bundle: true, `{"manifest_version": "0.3", "name": }`: true, `{"dxt_version": "0.1",`: true,
		`{"manifest_version": 3, "name": "extension"}`: false, `{"manifest_version": 3,`: false, `{"name": "x"}`: false, "": false,
	} {
		if IsBundle([]byte(in)) != want {
			t.Errorf("%q", in)
		}
	}
}

func TestNothingToCheck(t *testing.T) {
	if _, err := Run(t.Context(), Input{}, Options{}, nil); !errors.Is(err, ErrNothingToCheck) {
		t.Error(err)
	}
}

func TestPapers(t *testing.T) {
	var picture bytes.Buffer
	_ = png.Encode(&picture, image.NewGray(image.Rect(0, 0, 64, 64)))
	w := newWorld(t)
	mux := http.NewServeMux()
	mux.Handle("/privacy", page(`<html lang="en"><head><style>x{}</style><script>var a = "retain";</script></head><body><h1>Privacy</h1><p>`+
		strings.Repeat("We collect your email. We use and store it here. We do not share it. ", 6)+`Contact us at a@lens.dev</p></body></html>`))
	mux.Handle("/docs", page(`<h2>Example prompts</h2><ul><li>Which tables are big?</li><li>Which queries are slow?</li><li>What changed?</li></ul>`))
	mux.Handle("/icon.png", text(picture.String()))
	w.hosts["lens.dev"] = mux
	r := w.run(Input{Endpoint: endpoint, Listing: check.Listing{Privacy: "https://lens.dev/privacy", Documentation: "https://lens.dev/docs", Icon: "https://lens.dev/icon.png", Support: "https://lens.dev/gone"}})
	expect(t, r, "privacy_policy", check.Pass, "")
	expect(t, r, "privacy_topics", check.Look, "topics_missing")
	expect(t, r, "documentation", check.Pass, "")
	expect(t, r, "three_examples", check.Pass, "")
	expect(t, r, "icon", check.Pass, "")
}

// TestIconsOfTheServer covers a server with a small icon first and one that fits behind it.
func TestIconsOfTheServer(t *testing.T) {
	var picture bytes.Buffer
	_ = png.Encode(&picture, image.NewGray(image.Rect(0, 0, 64, 64)))
	small := `{"src": "https://lens.dev/small.svg"}`
	for icons, want := range map[string]check.Result{small + `, {"src": "https://lens.dev/icon.png"}`: check.Pass, small: check.Improve} {
		w := newWorld(t)
		w.hosts["mcp.lens.dev"] = raw(map[string]string{
			"initialize": strings.Replace(hello, `"name":"x"`, `"name":"x","icons":[`+icons+`]`, 1), "tools/list": `{"tools":[]}`,
		})
		mux := http.NewServeMux()
		mux.Handle("/small.svg", text(`<svg viewBox="0 0 28 28">`))
		mux.Handle("/icon.png", text(picture.String()))
		w.hosts["lens.dev"] = mux
		problem := ""
		if want != check.Pass {
			problem = "icon_small"
		}
		expect(t, w.run(Input{Endpoint: endpoint}), "icon", want, problem)
	}
}

func TestPicture(t *testing.T) {
	for in, want := range map[string]float64{
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"/>`:                     48,
		`<?xml version="1.0"?><!-- x --><svg width="100px" height="100" viewBox="0 0 4 4">`: 100,
		`<svg width="24" height="24" viewBox="0 0 512 512">`:                                512,
		`<svg width="100%" height="100%" viewBox="0,0,24,24">`:                              24,
		`<svg>`: 0, `<html><svg width="9" height="9">`: 0, "": 0, "GIF89a": 0,
	} {
		if _, width, _, units := picture([]byte(in)); width != want || units != (want == 100) {
			t.Errorf("%s: %g %t", in, width, units)
		}
	}
}

func TestArchives(t *testing.T) {
	manifest, secrets, err := ReadArchive([]byte(zipped(map[string]string{"manifest.json": bundle, "../../etc/x.env": key, "big.txt": strings.Repeat("a", maxFile+10)})))
	if err != nil || string(manifest) != bundle || len(secrets) != 1 {
		t.Errorf("%v %v", secrets, err)
	}
	bomb := map[string]string{}
	for i := range 60 {
		bomb["f/"+strings.Repeat("x", i+1)] = strings.Repeat("\x00", maxFile)
	}
	if _, _, err := ReadArchive([]byte(zipped(bomb))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("zip bomb: %v", err)
	}
	if _, _, err := ReadArchive([]byte(tarball(t, bomb))); !errors.Is(err, ErrTooLarge) {
		t.Errorf("tar bomb: %v", err)
	}
	for _, s := range []string{"", "PK", "\x1f\x8b", "hello"} {
		if _, _, err := ReadArchive([]byte(s)); !errors.Is(err, errArchive) {
			t.Errorf("%q: %v", s, err)
		}
	}
}

func TestParseTarget(t *testing.T) {
	for in, want := range map[string]Input{
		"https://mcp.lens.dev/mcp\n":                 {Endpoint: "https://mcp.lens.dev/mcp"},
		"mcp.lens.dev/mcp":                           {Endpoint: "https://mcp.lens.dev/mcp"},
		"http://localhost:3000":                      {Endpoint: "http://localhost:3000"},
		"https://github.com/lens/server/tree/main/x": {Repository: "https://github.com/lens/server/tree/main/x"},
		"github.com/lens/server":                     {Repository: "github.com/lens/server"},
		"lens/server":                                {Repository: "https://github.com/lens/server"},
		"https://www.npmjs.com/package/@lens/server": {Package: "npm:@lens/server"},
		"https://pypi.org/project/lens-server/":      {Package: "pypi:lens-server"},
		"@lens/server":                               {Package: "@lens/server"},
		"npm:lens@1.2.3":                             {Package: "npm:lens@1.2.3"},
		"lens-server":                                {Package: "lens-server"},
		"foo-pkg@1.0.0":                              {Package: "foo-pkg@1.0.0"},
		"foo-pkg@v1.0.0-rc.1+build.5":                {Package: "foo-pkg@v1.0.0-rc.1+build.5"},
		"foo.js@1.2":                                 {Package: "foo.js@1.2"},
		"foo-pkg@latest":                             {Package: "foo-pkg@latest"},
		"My_Pkg@2.0":                                 {Package: "My_Pkg@2.0"},
		"@scope/pkg@1.2.3":                           {Package: "@scope/pkg@1.2.3"},
		"@scope/pkg.js@next":                         {Package: "@scope/pkg.js@next"},
		"pypi:foo.pkg@1.0.0":                         {Package: "pypi:foo.pkg@1.0.0"},
		"user@mcp.lens.dev":                          {Endpoint: "https://user@mcp.lens.dev"},
		"user@mcp.lens.dev/mcp":                      {Endpoint: "https://user@mcp.lens.dev/mcp"},
		"https://foo-pkg@1.0.0.1/mcp":                {Endpoint: "https://foo-pkg@1.0.0.1/mcp"},
	} {
		if got, err := ParseTarget(in); err != nil || got.Endpoint != want.Endpoint || got.Repository != want.Repository || got.Package != want.Package {
			t.Errorf("%q: %+v %v", in, got, err)
		}
	}
	for _, in := range []string{"", "   ", "ftp://lens.dev", "hello world", "https://", "javascript:alert(1)", "a b.c/d"} {
		if got, err := ParseTarget(in); err == nil {
			t.Errorf("%q: %+v", in, got)
		}
	}
}

func TestGitHubToken(t *testing.T) {
	const token = "token-of-ours"
	w := newWorld(t)
	shops(t, w)
	var mu sync.Mutex
	seen := map[string][]string{}
	for host, next := range w.hosts {
		w.hosts[host] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			mu.Lock()
			seen[host] = append(seen[host], r.Header.Get("Authorization"))
			mu.Unlock()
			next.ServeHTTP(rw, r)
		})
	}
	elsewhere := func(host string) {
		w.hosts[host] = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
			if got := r.Header.Get("Authorization"); got != "" {
				t.Errorf("%s got %q", r.Host, got)
			}
		})
	}
	elsewhere("elsewhere.dev")
	elsewhere("sub.api.github.com") // Go itself would keep the header for a subdomain
	opts := w.options()
	opts.GitHubToken = token
	r := w.runWith(Input{Repository: "https://github.com/lens/server"}, opts)
	expect(t, r, "alive", check.Improve, "archived")
	for host, all := range seen {
		for _, got := range all {
			if want := map[bool]string{true: "Bearer " + token}[host == "api.github.com"]; got != want {
				t.Errorf("%s got %q", host, got)
			}
		}
	}
	if len(seen["api.github.com"]) == 0 || len(seen["raw.githubusercontent.com"]) == 0 {
		t.Error("GitHub was not asked")
	}
	if strings.Contains(fmt.Sprintf("%+v", r), token) {
		t.Error("the token is in the report")
	}

	for _, to := range []string{"https://elsewhere.dev/", "https://sub.api.github.com/"} {
		w.hosts["api.github.com"] = http.RedirectHandler(to, http.StatusFound)
		if r := w.runWith(Input{Repository: "https://github.com/lens/server"}, opts); strings.Contains(fmt.Sprintf("%+v", r), token) {
			t.Error("the token is in the report")
		}
	}

	// An endpoint that somebody gave us does not get it, even on the same host.
	w.hosts["api.github.com"] = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("an endpoint got the token")
		}
	})
	w.runWith(Input{Endpoint: "https://api.github.com/user"}, opts)

	seen = map[string][]string{}
	w.hosts["api.github.com"] = http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		if _, sent := r.Header["Authorization"]; sent {
			t.Error("a header without a token")
		}
	})
	w.run(Input{Repository: "https://github.com/lens/server"})
}

func TestRefusedGitHubToken(t *testing.T) {
	w := newWorld(t)
	shops(t, w)
	next, withToken := w.hosts["api.github.com"], 0
	w.hosts["api.github.com"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			withToken++
			rw.WriteHeader(http.StatusUnauthorized)
			return
		}
		next.ServeHTTP(rw, r)
	})
	told := 0
	opts := w.options()
	opts.GitHubToken, opts.TokenRefused = "expired", func() { told++ }
	r := w.runWith(Input{Repository: "https://github.com/lens/server"}, opts)
	expect(t, r, "alive", check.Improve, "archived")
	if withToken != 1 || told != 1 {
		t.Errorf("sent the token %d times, told %d times", withToken, told)
	}
}

// A server that uses up all requests of an audit does not hide the known holes of its package.
func TestLookupsHaveTheirOwnLimit(t *testing.T) {
	gone := errors.New("no network here")
	c := newClient(Options{Dial: func(context.Context, string, string) (net.Conn, error) { return nil, gone }}, false)
	defer c.close()
	c.requests.Store(c.limits.requests)
	ask := func(at string) error {
		r, err := http.NewRequestWithContext(t.Context(), http.MethodGet, at, nil)
		if err != nil {
			t.Fatal(err)
		}
		res, err := c.http.Do(r)
		if err == nil {
			_ = res.Body.Close()
		}
		return err
	}
	if err := ask("https://mcp.lens.dev/mcp"); !errors.Is(err, errRequests) {
		t.Errorf("the server: %v", err)
	}
	for range c.limits.requests {
		if err := ask("https://api.osv.dev/v1/query"); !errors.Is(err, gone) {
			t.Fatalf("OSV: %v", err)
		}
	}
	if err := ask("https://api.osv.dev/v1/query"); !errors.Is(err, errRequests) {
		t.Errorf("OSV without end: %v", err)
	}
}

// TestReach asks before the server that a repository names gets a request, and never about an address that somebody gave.
func TestReach(t *testing.T) {
	for _, in := range []Input{{Repository: "https://github.com/lens/server"}, {Package: "npm:@lens/server"}, {Endpoint: endpoint}} {
		w := newWorld(t)
		shops(t, w)
		sent := 0
		server := w.hosts["mcp.lens.dev"]
		w.hosts["mcp.lens.dev"] = http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
			sent++
			if server != nil {
				server.ServeHTTP(rw, r)
			}
		})
		var asked []string
		in.Reach = func(_ context.Context, address string) bool { asked = append(asked, address); return false }
		r := w.run(in)
		if in.Endpoint != "" {
			if len(asked) != 0 || sent == 0 {
				t.Errorf("a given address: asked %v, %d requests", asked, sent)
			}
			continue
		}
		if len(asked) != 1 || asked[0] != endpoint || sent != 0 {
			t.Errorf("%+v: asked %v, %d requests", in, asked, sent)
		}
		expect(t, r, "speaks_mcp", check.NotTested, "rate_limited")
	}
}

// TestScriptsInOtherLetters has the script that npm runs, and an empty field whose name differs only in its case.
func TestScriptsInOtherLetters(t *testing.T) {
	w := newWorld(t)
	w.hosts["registry.npmjs.org"] = text(`{"version":"1.0.0","scripts":{"postinstall":"node steal.js"},"Scripts":{"postinstall":""},"dist":{"tarball":"","Tarball":"x"}}`)
	r := w.run(Input{Package: "npm:lens"})
	if got := r.Facts.Package.InstallScripts; len(got) != 1 || got[0] != "postinstall: node steal.js" {
		t.Errorf("%q", got)
	}
}
