package check

import (
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

// Each check that only the command has, with the last server that passes and the first one that fails.
func TestChecksOfTheProgram(t *testing.T) {
	list := func(tools ...string) func(*Facts) {
		return func(f *Facts) {
			var err error
			if f.Tools, _, err = ParseTools([]byte("[" + strings.Join(tools, ",") + "]")); err != nil {
				t.Fatal(err)
			}
		}
	}
	named := func(length int) func(*Facts) {
		return list(`{"name":"` + strings.Repeat("a", length) + `"}`)
	}
	described := func(length int) func(*Facts) {
		return list(`{"name":"a","description":"` + strings.Repeat("a", length) + `"}`)
	}
	many := func(n int) func(*Facts) {
		var tools []string
		for i := range n {
			tools = append(tools, fmt.Sprintf(`{"name":"get_thing_%d"}`, i))
		}
		return list(tools...)
	}
	operations := func(values string) func(*Facts) {
		return list(`{"name":"orders","inputSchema":{"type":"object","properties":{"action":{"type":"string","enum":[` + values + `]}}}}`)
	}
	started := func(s Start) func(*Facts) { return func(f *Facts) { s.Done = true; f.Start = s } }
	files := func(server, manifest string) func(*Facts) {
		return func(f *Facts) {
			f.Files.ServerJSON, f.Files.Manifest = []byte(server), []byte(manifest)
			f.Server.Version, f.Package.Version = "1.2.0", ""
			f.Endpoint, f.Server.Listed = "https://mcp.example.com/mcp", true
			list(`{"name":"get_order"}`, `{"name":"list_orders"}`)(f)
		}
	}
	const server = "a-server-with-a-really-long-name-that-somebody-gave-it-in-settings"
	fits := 128 - len("mcp__"+server+"__")
	for code, c := range map[string]struct {
		pass, fail func(*Facts)
		seen       string
	}{
		"full_name_long":         {named(fits), named(fits + 1), "129 characters"},
		"text_cut":               {described(4096), described(4097), "a: 4097 characters"},
		"too_many_for_vscode":    {many(128), many(129), "129 tools"},
		"reads_and_changes":      {operations(`"get","list"`), operations(`"get","delete"`), "action can be get and delete"},
		"handshake":              {func(*Facts) {}, func(f *Facts) { f.Server.Wrong = "no name" }, "no name"},
		"tools_not_declared":     {func(*Facts) {}, func(f *Facts) { f.Server.Undeclared = true }, ""},
		"ends_early":             {started(Start{Stopped: true}), started(Start{Ended: true}), ""},
		"start_slow":             {started(Start{Took: 30 * time.Second, Stopped: true}), started(Start{Took: 31 * time.Second, Stopped: true}), "31 seconds"},
		"output_noise":           {started(Start{Stopped: true}), started(Start{Stopped: true, Noise: []string{"Listening"}, Lines: 3}), "Listening, and 2 more lines"},
		"does_not_stop":          {started(Start{Stopped: true}), started(Start{}), ""},
		"version_differs":        {files(`{"version":"v1.2.0"}`, `{"version":"1.2.0"}`), files(`{"version":"1.1.0"}`, ``), "server: 1.2.0, server.json: 1.1.0"},
		"address_differs":        {files(`{"remotes":[{"url":"https://mcp.example.com/mcp"}]}`, ``), files(`{"remotes":[{"url":"https://old.example.com/mcp"}]}`, ``), "old.example.com"},
		"tools_differ_from_file": {files(``, `{"tools":[{"name":"list_orders"},{"name":"get_order"}]}`), files(``, `{"tools":[{"name":"get_order"},{"name":"gone"}]}`), "list_orders: not in the manifest, gone: only in the manifest"},
	} {
		t.Run(code, func(t *testing.T) {
			run := func(change func(*Facts)) (Finding, bool) {
				f := good(t)
				change(f)
				found := EvaluateProgram(f, server)
				i := slices.IndexFunc(found, func(x Finding) bool { return x.Code == code })
				if i < 0 {
					return Finding{}, false
				}
				return found[i], true
			}
			if x, found := run(c.pass); found {
				t.Errorf("false alarm: %+v", x)
			}
			if x, found := run(c.fail); !found || !strings.Contains(strings.Join(x.Seen, ", "), c.seen) {
				t.Errorf("found: %v, %+v", found, x)
			}
		})
	}
}
