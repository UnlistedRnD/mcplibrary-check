package collect

import (
	"strings"
	"testing"
)

// FuzzAnswers gives hostile bytes to every parser of an answer. None may panic.
func FuzzAnswers(f *testing.F) {
	for _, s := range []string{goodResource, goodIssuer, pointer, bundle, hello, "event: endpoint\ndata: /x\n\ndata: {\"result\":{}}\r\n\r\n",
		"User-agent: MCPLibraryAudit\nDisallow: /*x$", `<svg viewBox="0 0 48 48">`, `<html lang="de"><li>a<script>b`, "[project]\nname = \"a\"\n",
		`[{"error":{"code":1,"data":{"supported":["x"]}}}]`, `{"packages":[{"registryType":"npm","identifier":"a"}],"remotes":[{"url":"https://a.b"}]}`,
		zipped(map[string]string{"manifest.json": bundle}), tarball(f, map[string]string{"a/b": "c"})} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(_ *testing.T, data []byte) {
		s := string(data)
		challenge(s)
		wellKnown(s, "x")
		refusedBy(s, "/mcp")
		_, _, _ = visibleText(data)
		picture(data)
		dataURL(s)
		names(map[string][]byte{"server.json": data, "package.json": data, "pyproject.toml": data})
		remoteAddress(data)
		bundledTools(data)
		IsBundle(data)
		namesDomains(data)
		_, _, _ = ReadArchive(data)
		_ = events(strings.NewReader(s), 1<<16, func(_, message string) bool {
			parseMessage([]byte(message))
			return true
		})
		if result, failure, ok := parseMessage(data); ok {
			r := reply{rpc: true, result: result, err: failure}
			supported(r)
			new(session).legacyInfo(r)
			new(session).modernInfo(r, nil)
		}
	})
}

func FuzzParseTarget(f *testing.F) {
	for _, s := range []string{"https://a.dev/mcp", "github.com/a/b/tree/main/c", "npm:@a/b@1", "https://pypi.org/project/x", "a/b", "http://[::1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		in, err := ParseTarget(s)
		if err == nil && in.Endpoint+in.Repository+in.Package == "" {
			t.Errorf("%q leads to nothing", s)
		}
		sameHost(s, s)
	})
}
