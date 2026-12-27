package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"unicode/utf8"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
	"github.com/UnlistedRnD/mcplibrary-check/run"
)

// target is the server that is tested.
type target struct {
	input   collect.Input
	command *collect.Command
	// folder says that it belongs to the project in this folder.
	folder bool
	// found says that nobody named it: a file of this folder did.
	found bool
}

func (t target) String() string {
	switch {
	case t.command != nil:
		return strings.Join(t.command.Args, " ")
	case t.input.Endpoint != "":
		return t.input.Endpoint
	}
	return t.input.Repository + t.input.Package
}

// find returns the server from the command line, or the one of this folder.
func (p *program) find(ctx context.Context, f *flags, more map[string]string) (target, error) {
	switch {
	case f.command:
		return target{command: p.started(f.target, more), folder: true}, nil
	case len(f.target) == 1:
		in, err := collect.ParseTarget(f.target[0])
		// A bare word may be a mistyped file. It must not become the package of a stranger.
		named := strings.Contains(f.target[0], "://") || strings.HasPrefix(f.target[0], "npm:") || strings.HasPrefix(f.target[0], "pypi:")
		if err != nil || !named {
			return target{}, wrong("This is no address: it has to begin with https://, or with http:// on this computer. A local server comes after --, for example: mcplibrary %s -- node dist/index.js", f.name) // it can hold a key, and the action shows this to everybody
		}
		if f.offline && in.Endpoint == "" {
			return target{}, wrong("--offline does not go together with %s, because it has to be looked up", f.target[0])
		}
		return target{input: in, folder: in.Endpoint != "" && slices.Contains(remotes(p.file("server.json")), in.Endpoint)}, nil
	}
	found := p.look(more)
	if len(found) == 0 {
		return target{}, wrong("no server was found in server.json, manifest.json, .mcp.json or package.json.\nName it: mcplibrary %s https://mcp.example.com/mcp, or: mcplibrary %s -- node dist/index.js", f.name, f.name)
	}
	const most = 4000
	found = slices.DeleteFunc(found, func(c candidate) bool {
		if utf8.RuneCountInString(c.shown()) <= most {
			return false
		}
		by := "-- followed by its command"
		if c.command == nil {
			by = "followed by its address"
		}
		p.say("One server in %s is too long to show, so it is not offered. Look at it in %s. To test it, start it by hand: mcplibrary %s %s", c.from, c.from, f.name, by)
		return true
	})
	if len(found) == 0 {
		return target{}, failure{exitUsage, "Nothing was started"}
	}
	p.say("Found in this folder:")
	for i, c := range found {
		if f.yes || !p.person { // nobody is asked, and this may be a public log
			p.say("  %d  %-14s %s", i+1, c.from, check.Clean(c.shown(), most))
		} else { // nothing is blacked out, because the folder could declare a part of it a secret
			_, _ = fmt.Fprintf(p.errors, "  %d  %-14s %s\n", i+1, c.from, c.shown())
		}
	}
	if slices.ContainsFunc(found, func(c candidate) bool { return c.command != nil }) {
		p.say("A command runs in this folder, so files such as .npmrc can change what it does.")
	}
	switch {
	case f.yes:
		p.say("Taking 1.")
		return found[0].target, nil
	case !p.person:
		return target{}, wrong("Nobody is here to choose. Name the server, or add --yes to take the first one")
	}
	_, _ = fmt.Fprintf(p.errors, "Which one? Enter for 1, n for none: ")
	line, err := p.line(ctx)
	if err != nil {
		return target{}, err
	}
	for i := range found {
		if line == fmt.Sprint(i+1) || line == "" && i == 0 || strings.EqualFold(line, "y") && i == 0 {
			return found[i].target, nil
		}
	}
	return target{}, failure{exitUsage, "Nothing was started"}
}

// line reads one answer of the person, who can also end the program here.
func (p *program) line(ctx context.Context) (string, error) {
	if p.answers == nil {
		p.answers = bufio.NewReader(p.in)
	}
	answer := make(chan string, 1)
	go func() {
		line, err := p.answers.ReadString('\n')
		if err != nil && line == "" {
			line = "n" // the input was closed, which is no yes
		}
		answer <- strings.TrimSpace(line)
	}()
	select {
	case line := <-answer:
		return line, nil
	case <-ctx.Done():
		return "", failure{exitUsage, "\nStopped. Nothing was started or sent"}
	}
}

// asked is what mcplibrary.yaml decides about this run, and what would leave this computer because of a file of the folder.
type asked struct {
	folder []string // what it wants, line by line
	calls  []call   // tool calls of its own tests
	values []string // variables of the environment that would go to the server
	kept   bool     // the sign-in of the keychain would go to an address that only the folder names
}

// call is a tool call as mcplibrary.yaml has it.
type call struct{ tool, with string }

// setting shows a variable that a file of the folder sets, with the whole value as written there. Some, such as NODE_OPTIONS or
// npm_config_registry, decide what is loaded. ${NAME} is not filled in.
func setting(name, value string) string {
	return visible([]string{name}, "") + "=" + visible([]string{value}, "")
}

// agree is the one question about everything that the folder decides beyond the server itself, because the folder may be of a stranger.
// --yes answers what the folder wants. Values that go to a remote server need --send with their names, also with --yes.
func (p *program) agree(ctx context.Context, f *flags, t target, q asked) error {
	remote := t.input.Endpoint != ""
	q.values = slices.DeleteFunc(q.values, func(n string) bool { return slices.Contains(f.send, n) || p.getenv(n) == "" || f.yes && !remote })
	for _, c := range q.calls {
		q.folder = append(q.folder, "calls "+visible([]string{c.tool}, "")+" "+plainly(c.with))
	}
	if f.yes {
		q.folder = nil
	}
	if q.folder == nil && len(q.values) == 0 && !q.kept {
		return nil
	}
	to := "the local server"
	if remote {
		host := t.input.Endpoint
		if u, err := url.Parse(host); err == nil {
			host = u.Host
		}
		to = visible([]string{host}, "") + " (" + visible([]string{t.input.Endpoint}, "") + ")"
	}
	var lines, need []string
	if q.folder != nil {
		lines, need = append(lines, run.File+" of this folder wants this:"), append(need, "--yes")
		for _, l := range q.folder {
			lines = append(lines, "  "+l)
		}
	}
	if q.kept {
		lines = append(lines, "Your sign-in from the keychain would go to "+to)
	}
	if len(q.values) > 0 {
		lines = append(lines, "These variables of your environment would go to "+to+":")
		for _, n := range q.values {
			lines = append(lines, "  "+n)
		}
		if remote {
			need = append(need, "--send "+strings.Join(q.values, ","))
		}
	}
	if err := p.display(strings.Join(lines, "\n")); err != nil {
		return err
	}
	if !p.person {
		return wrong("Nobody is here to agree. If you agree, add %s", strings.Join(need, " "))
	}
	_, _ = fmt.Fprint(p.errors, "Go on? y to agree, Enter for no: ")
	a, err := p.line(ctx)
	if err != nil {
		return err
	}
	if !strings.EqualFold(a, "y") && !strings.EqualFold(a, "yes") {
		return failure{exitUsage, "Nothing was started or sent"}
	}
	return nil
}

// display writes what a person has to agree to. Nothing in it is blacked out, because the folder could declare a part of it a secret,
// so the caller has made it visible and it holds no value of the environment. Without a person this may be a public log.
func (p *program) display(text string) error {
	const most = 40_000
	if utf8.RuneCountInString(text) > most {
		return wrong("This folder decides more than anybody can read, so look at %s yourself and use --yes", run.File)
	}
	if !p.person {
		for line := range strings.Lines(text) {
			text := strings.TrimLeft(line, " ")
			p.say("%s", line[:len(line)-len(text)]+check.Clean(text, most))
		}
		return nil
	}
	_, _ = fmt.Fprintln(p.errors, text)
	return nil
}

type candidate struct {
	target
	from string
	// sets holds the variables that the file sets, as they are written there. Some, such as NODE_OPTIONS, change what is started.
	sets map[string]string
}

// shown is all that the person agrees to: every argument as it is, with its borders and line breaks. So no key is hidden here.
func (c candidate) shown() string {
	parts := []string{c.input.Endpoint}
	if c.command != nil {
		parts = c.command.Args
	}
	text := visible(parts, " ")
	if c.sets != nil {
		names, values := slices.Sorted(maps.Keys(c.sets)), ""
		for _, n := range names {
			if c.sets[n] != "" {
				values += "\n       " + setting(n, c.sets[n])
			}
		}
		text += "   (sets " + visible(names, ", ") + ")" + values
	}
	return text
}

// visible puts quotes around a text in which something could be overlooked, and writes what cannot be seen as \n or \u202e.
func visible(parts []string, between string) string {
	out := make([]string, len(parts))
	for i, s := range parts {
		out[i] = s
		if s == "" || check.Printable(s) != s || strings.ContainsAny(s, "\n \"") {
			out[i] = plainly(strconv.Quote(s)) // Quote leaves letters without a look as they are
		}
	}
	return strings.Join(out, between)
}

// plainly writes what cannot be seen in a JSON text as \u202e. The rest stays readable.
func plainly(s string) string {
	var b strings.Builder
	last := rune(0)
	for _, r := range s {
		before := last
		if last = r; check.Seen(before, r) {
			b.WriteRune(r)
		} else {
			q := strconv.QuoteRuneToASCII(r)
			b.WriteString(q[1 : len(q)-1])
		}
	}
	return b.String()
}

func (p *program) file(name string) []byte {
	const most = 5 << 20
	path := filepath.Join(p.dir, name)
	if info, err := os.Stat(path); err != nil || !info.Mode().IsRegular() { // a pipe or device in the folder of a stranger never ends
		return nil
	}
	f, err := os.Open(path) //nolint:gosec // a file of the project, with a fixed name
	if err != nil {
		return nil
	}
	defer f.Close() //nolint:errcheck // only read
	b, err := io.ReadAll(io.LimitReader(f, most+1))
	if err != nil || len(b) > most {
		return nil
	}
	return b
}

// settings reads a file of our own. If it is there but cannot be read, what stands in it must not be left out without a word.
func (p *program) settings(name string) ([]byte, error) {
	b := p.file(name)
	if b != nil {
		return b, nil
	}
	info, err := os.Stat(filepath.Join(p.dir, name))
	if errors.Is(err, os.ErrNotExist) || err == nil && info.Size() == 0 && info.Mode().IsRegular() {
		return nil, nil
	}
	return nil, failure{exitUsage, name + " is there, but cannot be read. It has to be a file under 5 MB that you may open"}
}

func remotes(serverJSON []byte) (out []string) {
	var s struct {
		Remotes []struct {
			URL string `json:"url"`
		} `json:"remotes"`
	}
	_ = check.Unmarshal(serverJSON, &s)
	for _, r := range s.Remotes {
		if u, err := url.Parse(r.URL); err == nil && (u.Scheme == "https" || u.Scheme == "http") && !strings.Contains(r.URL, "{") {
			out = append(out, r.URL)
		}
	}
	return out
}

type launch struct {
	Command string            `json:"command"`
	Args    []string          `json:"args"`
	Env     map[string]string `json:"env"`
	URL     string            `json:"url"`
}

// look reads the four files in which a project names its server.
func (p *program) look(more map[string]string) (out []candidate) {
	for _, name := range []string{"server.json", "manifest.json", ".mcp.json", "package.json"} {
		if b := p.file(name); b != nil && !json.Valid(b) {
			p.say("%s is no valid JSON, so it was not read.", name)
		}
	}
	add := func(from string, t target, env map[string]string) {
		t.folder, t.found = true, true
		out = append(out, candidate{t, from, env})
	}
	for _, address := range remotes(p.file("server.json")) {
		add("server.json", target{input: collect.Input{Endpoint: address}}, nil)
	}
	var bundle struct {
		Server struct {
			Config launch `json:"mcp_config"`
		} `json:"server"`
	}
	_ = check.Unmarshal(p.file("manifest.json"), &bundle)
	if l := bundle.Server.Config; l.Command != "" && !strings.Contains(strings.Join(l.Args, " "), "${user_config") {
		for i := range l.Args {
			l.Args[i] = strings.NewReplacer("${__dirname}", p.dir, "${/}", string(filepath.Separator)).Replace(l.Args[i])
		}
		add("manifest.json", target{command: p.started(append([]string{l.Command}, l.Args...), p.expand(l.Env, more))}, l.Env)
	}
	var settings struct {
		Servers map[string]launch `json:"mcpServers"`
	}
	_ = check.Unmarshal(p.file(".mcp.json"), &settings)
	names := make([]string, 0, len(settings.Servers))
	for name := range settings.Servers {
		names = append(names, name)
	}
	slices.Sort(names)
	for _, name := range names {
		switch l := settings.Servers[name]; {
		case l.Command != "":
			add(".mcp.json", target{command: p.started(append([]string{l.Command}, l.Args...), p.expand(l.Env, more))}, l.Env)
		case strings.HasPrefix(l.URL, "https://"), strings.HasPrefix(l.URL, "http://"):
			add(".mcp.json", target{input: collect.Input{Endpoint: l.URL}}, nil)
		}
	}
	var node struct {
		Name string          `json:"name"`
		Bin  json.RawMessage `json:"bin"`
	}
	_ = check.Unmarshal(p.file("package.json"), &node)
	var one string
	var many map[string]string
	if check.Unmarshal(node.Bin, &one) == nil && one != "" {
		many = map[string]string{node.Name: one}
	} else {
		_ = check.Unmarshal(node.Bin, &many)
	}
	bins := []string{}
	for _, file := range many {
		if !filepath.IsLocal(file) || strings.HasPrefix(file, "-") { // npm takes only files of the package, and node reads the other as an option
			continue
		}
		if _, err := os.Stat(filepath.Join(p.dir, file)); err == nil && !slices.Contains(bins, file) {
			bins = append(bins, file)
		}
	}
	slices.Sort(bins)
	for _, file := range bins {
		add("package.json", target{command: p.started([]string{"node", file}, more)}, nil)
	}
	return out
}

var variable = regexp.MustCompile(`\$\{([A-Za-z_][A-Za-z0-9_]*)(?::-([^}]*))?\}`)

// expand fills in the variables of .mcp.json and notes which values are secrets.
func (p *program) expand(env, more map[string]string) map[string]string {
	out := map[string]string{}
	for k, v := range env {
		out[k] = variable.ReplaceAllStringFunc(v, func(m string) string {
			parts := variable.FindStringSubmatch(m)
			if value, ok := p.given(parts[1]); ok {
				p.noteSecret(k+" "+parts[1], value)
				return value
			}
			return parts[2]
		})
		if out[k] == v {
			p.noteSecret(k, v)
		}
	}
	for k, v := range more {
		out[k] = v
	}
	return out
}

func (p *program) noteSecret(name, value string) {
	if run.Secret(name, value) {
		p.secrets = append(p.secrets, value)
	}
}

// own says that a variable belongs to us or to the build. No file of the folder can name it.
func (p *program) own(name string) bool {
	return strings.HasPrefix(name, "MCPLIBRARY_") || p.getenv("GITHUB_ACTIONS") == "true" &&
		(strings.HasPrefix(name, "ACTIONS_") || strings.HasPrefix(name, "INPUT_") || name == "GITHUB_TOKEN" || name == "GH_TOKEN")
}

// given is what a file of the folder gets for a variable that it names.
func (p *program) given(name string) (string, bool) {
	if p.own(name) {
		p.withheld = append(p.withheld, name)
		return "", false
	}
	return p.lookup(name)
}

// started prepares a local server. It gets our environment without what belongs to us and to the build.
func (p *program) started(args []string, more map[string]string) *collect.Command {
	c := &collect.Command{Args: args, Dir: p.dir}
	for _, e := range p.environ {
		name, _, _ := strings.Cut(e, "=")
		if p.own(name) {
			continue
		}
		c.Env = append(c.Env, e)
	}
	for k, v := range more {
		c.Env = append(c.Env, k+"="+v)
	}
	return c
}

// outside prepares a program that is not one of the folder: npx, uvx or git. When npm started us in the folder, it put the programs of the
// folder in front in PATH and its settings into the environment. Both stay out. A person's own ~/.npmrc is read as always.
func (p *program) outside(args []string, more map[string]string) (*collect.Command, error) {
	c := p.started(args, nil)
	byNPM := p.getenv("npm_execpath") != ""
	env := c.Env
	c.Env = nil
	for _, e := range env {
		name, value, _ := strings.Cut(e, "=")
		switch {
		case byNPM && strings.HasPrefix(name, "npm_config_"):
			continue
		case strings.EqualFold(name, "PATH"):
			e = name + "=" + strings.Join(p.outsideFolders(value), string(os.PathListSeparator))
		}
		c.Env = append(c.Env, e)
	}
	for k, v := range more {
		c.Env = append(c.Env, k+"="+v)
	}
	for _, folder := range p.outsideFolders(os.Getenv("PATH")) {
		if file, err := exec.LookPath(filepath.Join(folder, args[0])); err == nil {
			c.Args = append([]string{file}, args[1:]...)
			return c, nil
		}
	}
	return nil, fmt.Errorf("%s was not found outside of this folder: %w", args[0], exec.ErrNotFound)
}

// outsideFolders leaves out of a PATH what belongs to the project: the tested folder, what is relative to it, and node_modules/.bin in it
// or above it. Other folders below it stay, because the tested folder can be the home folder of the person.
func (p *program) outsideFolders(path string) (out []string) {
	resolved := func(s string) string {
		if r, err := filepath.EvalSymlinks(s); err == nil {
			return r
		}
		return filepath.Clean(s)
	}
	dir := resolved(p.dir)
	within := func(folder, in string) bool {
		rel, err := filepath.Rel(in, folder)
		return err == nil && (rel == "." || filepath.IsLocal(rel))
	}
	bin := string(filepath.Separator) + filepath.Join("node_modules", ".bin")
	ofProject := func(folder string) bool {
		root, found := strings.CutSuffix(folder, bin)
		root = resolved(root)
		return resolved(folder) == dir || found && (within(root, dir) || within(dir, root))
	}
	for _, folder := range filepath.SplitList(path) {
		if filepath.IsAbs(folder) && !ofProject(filepath.Clean(folder)) && !ofProject(resolved(folder)) {
			out = append(out, folder)
		}
	}
	return out
}

// project reads what the folder says about its server.
func (p *program) project() *collect.Project {
	f := check.Files{ServerJSON: p.file("server.json"), Readme: string(p.file("README.md")), BundleReason: "no_bundle"}
	if m := p.file("manifest.json"); collect.IsBundle(m) {
		f.Manifest = m
	}
	for _, name := range []string{"server.json", "manifest.json", ".mcp.json", "package.json", "README.md"} {
		if kind := check.FindSecret(string(p.file(name))); kind != "" {
			f.Secrets = append(f.Secrets, check.Secret{File: name, Kind: kind})
		}
	}
	out := &collect.Project{Files: f, Package: p.pack(), Repo: check.Repo{Reason: "own_files"}}
	if out.Package.Name == "" {
		out.Package.Reason = "no_package"
	} else {
		out.Package.Found = true
	}
	if out.Package.Licence == "" && (p.file("LICENSE") != nil || p.file("LICENSE.md") != nil || p.file("LICENCE") != nil) {
		out.Package.Licence = "LICENSE"
	}
	return out
}

func (p *program) pack() check.Package {
	var node struct {
		Name       string            `json:"name"`
		Version    string            `json:"version"`
		Private    bool              `json:"private"`
		Licence    json.RawMessage   `json:"license"`
		Homepage   string            `json:"homepage"`
		Repository json.RawMessage   `json:"repository"`
		Scripts    map[string]string `json:"scripts"`
	}
	if b := p.file("package.json"); b != nil && check.Unmarshal(b, &node) == nil && !node.Private {
		out := check.Package{Registry: "npm", Name: node.Name, Version: node.Version, Homepage: node.Homepage,
			Licence: collect.Loose(node.Licence, "type"), Repository: collect.Loose(node.Repository, "url")}
		for _, name := range []string{"preinstall", "install", "postinstall"} {
			if node.Scripts[name] != "" {
				out.InstallScripts = append(out.InstallScripts, name+": "+node.Scripts[name])
			}
		}
		return out
	}
	out := check.Package{}
	part := ""
	for line := range strings.Lines(string(p.file("pyproject.toml"))) {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "[") {
			part = strings.Trim(line, "[] ")
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		value = strings.Trim(strings.TrimSpace(value), `"'`)
		switch key = strings.ToLower(strings.TrimSpace(key)); {
		case part == "project" && key == "name":
			out.Registry, out.Name = "pypi", value
		case part == "project" && key == "version":
			out.Version = value
		case part == "project" && key == "license":
			out.Licence = value
		case part == "project.urls" && (key == "repository" || key == "source" || key == "homepage" && out.Repository == "" && strings.Contains(value, "github.com")):
			out.Repository = value
		}
	}
	return out
}
