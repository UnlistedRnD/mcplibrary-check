package main

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"fmt"
	"maps"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
	"github.com/UnlistedRnD/mcplibrary-check/collect"
	"github.com/UnlistedRnD/mcplibrary-check/compare"
	"github.com/UnlistedRnD/mcplibrary-check/connect"
	"github.com/UnlistedRnD/mcplibrary-check/report"
	"github.com/UnlistedRnD/mcplibrary-check/rules"
	texts "github.com/UnlistedRnD/mcplibrary-check/rules/program"
	"github.com/UnlistedRnD/mcplibrary-check/run"
)

// hider blacks out the secrets that are known now. Results and files are hidden value by value before they are written, plain lines as a whole.
func (p *program) hider() func(string) string { return report.NewRedactor(p.secrets).Hide }

func (p *program) hide(s string) string { return p.hider()(s) }

func (p *program) config() (run.Config, error) {
	b, err := p.settings(run.File)
	if err != nil {
		return run.Config{}, err
	}
	c, err := run.Parse(b, p.given)
	p.secrets = append(p.secrets, c.Secrets...)
	if err != nil && p.withheld != nil {
		slices.Sort(p.withheld)
		return c, wrong("%s: %s is withheld, because it belongs to mcplibrary or to this build", run.File, check.Clean(strings.Join(slices.Compact(p.withheld), ", "), 250))
	}
	if err != nil {
		return c, wrong("%s", err)
	}
	return c, nil
}

// visit is one look at a server with one sign-in.
type visit struct {
	target target
	login  string
	token  string
	facts  check.Facts
	found  []check.Finding
	opts   collect.Options
}

func (p *program) visit(ctx context.Context, f *flags, t target, login, token string) (*visit, error) {
	v := &visit{target: t, login: login, token: token, opts: p.options}
	v.opts.Waiting = func() { p.say("Waiting for the first answer of the server (up to 2 minutes) ...") }
	v.opts.AllowLocal, v.opts.Command, v.opts.AccessToken = true, t.command, token
	v.opts.Prompts, v.opts.Offline, v.opts.GitHubToken = true, f.offline, p.getenv("GITHUB_TOKEN")
	if t.folder {
		v.opts.Project = p.project()
	} else if t.input.Endpoint != "" {
		v.opts.Project = &collect.Project{Files: check.Files{Reason: "no_repository", BundleReason: "no_bundle"},
			Package: check.Package{Reason: "no_repository"}, Repo: check.Repo{Reason: "no_repository"}}
	}
	r, err := collect.Run(ctx, t.input, v.opts, nil)
	if err != nil {
		return nil, err
	}
	v.facts, v.found = r.Facts, r.Findings
	if why := v.unread(); why != "" {
		return nil, failed(exitNoServer, "%s", why)
	}
	if s := v.facts.Server; s.Reason != "" && !v.listed() {
		why := s.Problem
		if s.CertificateError != "" {
			why = "The certificate is " + s.CertificateError
		}
		if why == "" {
			why = rules.Reasons[s.Reason]
		}
		what := "The server could not be reached"
		if t.command != nil {
			what = "The server could not be started"
			if a := t.command.Args; len(a) == 1 && strings.Contains(a[0], " ") {
				why += ". Write the command without quotes around all of it"
			}
		}
		return nil, failed(exitNoServer, "%s: %s\n%s", what, check.Clean(t.String(), 300), check.Clean(why, 600))
	}
	if t.command != nil && !v.listed() {
		return nil, failed(exitNoServer, "The server was started, but did not list its tools: %s\n%s", check.Clean(t.String(), 300), check.Clean(v.facts.Server.Problem, 600))
	}
	if v.facts.TokenRefused {
		p.say("The server does not accept the token%s, so everything after the sign-in is not tested.", forLogin(login))
	}
	v.quiet()
	return v, nil
}

// unread says why nothing at all is known about a package or repository. Then no finding would be true.
func (v *visit) unread() string {
	in, f := v.target.input, &v.facts
	registry, name, _ := strings.Cut(in.Package, ":")
	place := map[string]string{"npm": "npm", "pypi": "PyPI"}[registry]
	switch {
	case in.Package != "" && !f.Package.Found && f.Package.Reason != "":
		return fmt.Sprintf("The package could not be read from %s. %s", place, reasonText(f.Package.Reason, false))
	case in.Package != "" && !f.Package.Found:
		return fmt.Sprintf("There is no package %s at %s", name, place)
	case in.Repository == "" || f.Repo.Found || f.Package.Found || f.Files.Readme != "" || f.Files.ServerJSON != nil || f.Files.Manifest != nil || f.Files.Names != nil:
		return ""
	case f.Repo.Reason != "":
		return "The repository could not be read from GitHub. " + reasonText(f.Repo.Reason, false)
	}
	return "There is no public repository at " + in.Repository
}

// onlyRead says why there are no tools of something that is published and names no remote server.
func (v *visit) onlyRead() string {
	registry, name, _ := strings.Cut(v.target.input.Package, ":")
	switch {
	case v.facts.Endpoint != "" || v.target.command != nil:
		return ""
	case registry == "npm":
		return "A package is only read, never started. To test its tools: mcplibrary check -- npx -y " + name
	case registry == "pypi":
		return "A package is only read, never started. To test its tools: mcplibrary check -- uvx " + name
	}
	return "A repository is only read, never started. To test its tools, run mcplibrary check in a clone of it"
}

func (v *visit) listed() bool { return v.facts.ToolsReason == "" }

// missing says why not all tools were seen, although nobody was told to sign in. Without any token that is no fault,
// because a build can never sign in to some servers. The settings name logins where a forgotten token has to be noticed.
func (v *visit) missing() []string {
	switch {
	case v.facts.MoreTools:
		return []string{fmt.Sprintf("The tool list was not read to its end. Only %d tools were seen, and most checks need all of them.", len(v.facts.Tools))}
	case v.listed():
		return nil
	case v.facts.TokenRefused:
		return []string{"The server does not accept the token" + forLogin(v.login) + ", so nothing after the sign-in was tested."}
	case v.facts.Auth.Asked:
		return nil
	case v.onlyRead() != "":
		return []string{v.onlyRead()}
	}
	return []string{"The tools were not seen. " + reasonText(cmp.Or(v.facts.Server.ListReason, v.facts.ToolsReason), false)}
}

func forLogin(login string) string {
	if login == "" {
		return ""
	}
	return " of the login " + login
}

// quiet takes back what is true for a server on the network, but says nothing about one that runs here.
func (v *visit) quiet() {
	local := collect.LocalEndpoint(v.facts.Endpoint)
	for i := range v.found {
		x := &v.found[i]
		reason := ""
		switch {
		case local && slices.Contains([]string{"public_https", "certificate", "oauth_https", "same_domain"}, x.Code):
			reason = "local_address"
		case v.target.command != nil && x.Code == "remote_needed":
			reason = "local_server"
		case v.opts.Project != nil && v.target.folder && x.Code == "package_found" && x.Result == check.Pass:
			reason = "own_files"
		}
		if reason != "" {
			x.Result, x.Problem, x.Reason, x.Seen = check.NotTested, "", reason, nil
		}
	}
}

func (v *visit) snapshot(hide func(string) string) (compare.Snapshot, error) {
	if !v.listed() && v.onlyRead() != "" {
		return compare.Snapshot{}, failure{exitNoServer, v.onlyRead()}
	}
	if !v.listed() {
		return compare.Snapshot{}, failure{exitNoServer, "The tools were not seen. " + reasonText(v.facts.ToolsReason, v.facts.Auth.Asked)}
	}
	if v.facts.MoreTools {
		return compare.Snapshot{}, failure{exitNoServer, "The tool list was not read to its end, so nothing was written or compared"}
	}
	return compare.New(v.facts.Server.Name, v.facts.Server.Version, v.facts.Tools, v.facts.Prompts, v.facts.Auth.Resource.List("scopes_supported"), hide)
}

func reasonText(reason string, asked bool) string {
	if asked {
		reason = "sign_in_needed"
	}
	if s := texts.Reasons[reason]; s != "" {
		return s
	}
	return rules.Reasons[reason]
}

var notInName = regexp.MustCompile(`[^A-Za-z0-9_-]+`)

// check runs everything. The commands baseline and fix-list only write the result in another way.
func (p *program) check(ctx context.Context, f *flags) error {
	c, err := p.config()
	if err != nil {
		return err
	}
	if f.failOn != "" {
		c.FailOn = f.failOn
	}
	t, err := p.find(ctx, f, c.Env)
	if err != nil {
		return err
	}
	r, _, err := p.full(ctx, f, c, t)
	if err != nil {
		return err
	}
	if f.name == "baseline" {
		return p.baseline(f, r)
	}
	if err := p.useBaseline(r); err != nil {
		return err
	}
	return p.write(f, r)
}

// full tests the server with each login and puts the results together.
func (p *program) full(ctx context.Context, f *flags, c run.Config, t target) (*report.Report, *visit, error) {
	logins, tokens, err := p.tokens(ctx, f, c, t, true)
	if err != nil {
		return nil, nil, err
	}
	var all *report.Report
	var first *visit
	missing, unable := p.withoutLogin(c, t, logins)
	for i, token := range tokens {
		v, err := p.visit(ctx, f, t, logins[i], token)
		if err != nil {
			return nil, nil, err
		}
		r := report.New(programVersion(), &v.facts, v.found, c.Targets, c.FailOn)
		r.AddProgram(check.EvaluateProgram(&v.facts, notInName.ReplaceAllString(v.facts.Server.Name, "-")))
		if t.input.Endpoint != "" {
			web := collect.NewWeb(t.input.Endpoint, v.opts)
			var signIn connect.Report
			if i == 0 {
				signIn = connect.Before(ctx, web, &v.facts, v.found)
			}
			if token != "" && v.facts.Auth.Asked {
				connect.Given(ctx, web, &v.facts, &signIn, token)
			}
			if i == 0 || len(signIn.Faults) > 0 {
				r.AddConnect(signIn)
			}
			r.Server.Address = check.Clean(t.input.Endpoint, 300)
		} else if t.command != nil {
			r.Server.Command = check.Clean(t.String(), 300)
		}
		missing = append(missing, v.missing()...)
		if err := p.ownTests(ctx, c, v, r, i == 0); err != nil {
			return nil, nil, err
		}
		if i > 0 {
			all.Merge(logins[i], logins[0], r)
			continue
		}
		unknown, err := p.compare(ctx, f, c, v, r)
		if err != nil {
			return nil, nil, err
		}
		missing = append(missing, unknown...)
		all, first = r, v
	}
	if ctx.Err() != nil {
		return nil, nil, failure{exitUsage, "Stopped. Not everything was tested"}
	}
	all.AddTests(unable)
	all.Missing = missing
	all.Ignore(c.Ignore)
	all.Missing = append(all.Missing, unregistered(all)...)
	for _, i := range c.Ignore {
		if !slices.Contains(all.Ignored, i) {
			p.say("The exception in %s for %s has no effect, because there is no such finding.", run.File, strings.TrimSpace(i.Check+" "+i.Tool))
		}
	}
	all.Finish()
	if t.folder {
		if root, err := os.OpenRoot(p.dir); err == nil {
			var command []string
			if t.command != nil {
				command = t.command.Args
			}
			all.Locate(root.FS(), command...)
			_ = root.Close()
		}
	}
	all.Hide(p.hider())
	return all, first, nil
}

// withoutLogin says which logins of the settings have no token, and gives their own tests. A local server has no logins.
func (p *program) withoutLogin(c run.Config, t target, logins []string) (missing []string, unable []run.Result) {
	for _, l := range c.Logins {
		if slices.Contains(logins, l) {
			continue
		}
		var tests []run.Test
		for _, x := range c.Tests {
			if x.Login == l {
				tests = append(tests, x)
			}
		}
		if t.input.Endpoint == "" {
			if tests != nil {
				p.say("The tests of the login %s do not run, because a local server has no logins.", l)
			}
			continue
		}
		why := tokenOf(l) + " is empty"
		missing = append(missing, "The login "+l+" was not tested, because "+why+".")
		unable = append(unable, run.Unable(tests, why)...)
	}
	return missing, unable
}

// unregistered says that no assistant got as far as the sign-in page, because the server lets only programs register that it knows.
// An exception in the settings says that this is wanted.
func unregistered(r *report.Report) []string {
	const code = "register_closed"
	if r.Connect == nil || slices.ContainsFunc(r.Connect.Assistants, func(a connect.Assistant) bool { return a.Reason != code }) ||
		!slices.ContainsFunc(r.Findings, func(f report.Finding) bool { return f.Code == code }) {
		return nil
	}
	return []string{"The sign-in was not tested for any assistant, because the server did not let our program register."}
}

func tokenOf(login string) string { return "MCPLIBRARY_TOKEN_" + strings.ToUpper(login) }

// ownTests is the only place from which a tool is called.
func (p *program) ownTests(ctx context.Context, c run.Config, v *visit, r *report.Report, first bool) error {
	var tests []run.Test
	active := false
	for _, t := range c.Tests {
		if t.Login == v.login || t.Login == "" && first {
			tests = append(tests, t)
			active = active || t.Active()
		}
	}
	if len(tests) == 0 {
		return nil
	}
	if !v.listed() {
		r.AddTests(run.Unable(tests, "the tools of the server were not seen"))
		return nil
	}
	if !active {
		r.AddTests(run.Tests(ctx, nil, tests))
		return nil
	}
	conn, err := collect.Open(ctx, v.target.input.Endpoint, v.opts)
	if err != nil {
		return failed(exitNoServer, "Your own tests could not run: %s", err)
	}
	defer conn.Close(ctx)
	r.AddTests(run.Tests(ctx, conn, tests))
	return nil
}

// tokens returns the logins of the settings with their tokens from the environment, or the one login there is. It is never empty.
// Before that, the person agrees to everything that the folder decides. calls says that its own tests will run.
func (p *program) tokens(ctx context.Context, f *flags, c run.Config, t target, calls bool) (logins, tokens []string, err error) {
	var q asked
	var uses []string
	if t.command != nil {
		uses = append(uses, "the server")
	}
	if _, _, packed := packageOf(f.against); calls && packed {
		uses = append(uses, visible([]string{f.against}, ""))
	}
	if uses != nil {
		for _, name := range slices.Sorted(maps.Keys(c.Set)) {
			q.folder = append(q.folder, "sets "+setting(name, c.Set[name])+" for "+strings.Join(uses, " and "))
		}
	}
	if t.input.Endpoint != "" {
		for _, l := range c.Logins {
			if token := p.getenv(tokenOf(l)); token != "" {
				logins, tokens, q.values = append(logins, l), append(tokens, token), append(q.values, tokenOf(l))
			}
		}
		if token := p.getenv("MCPLIBRARY_TOKEN"); tokens == nil && token != "" {
			logins, tokens = []string{""}, []string{token}
			if t.found {
				q.values = append(q.values, "MCPLIBRARY_TOKEN")
			}
		}
		if tokens == nil && p.person && t.found {
			_, err := p.keys.get(t.input.Endpoint)
			q.kept = err == nil
		}
	}
	if calls && (t.command != nil || t.input.Endpoint != "") {
		for _, x := range c.Tests {
			if x.Active() && (x.Login == "" || slices.Contains(logins, x.Login)) {
				q.calls = append(q.calls, call{x.Call, x.Written})
			}
		}
		q.values = append(slices.Clone(c.Sent), q.values...)
	}
	if err := p.agree(ctx, f, t, q); err != nil {
		return nil, nil, err
	}
	if tokens == nil {
		logins, tokens = []string{""}, []string{""}
		if t.input.Endpoint != "" && p.person {
			tokens[0] = p.kept(ctx, t.input.Endpoint)
		}
	}
	p.secrets = append(p.secrets, tokens...)
	return logins, tokens, nil
}

// compare looks for an earlier version: the one that was named, otherwise mcp-tools.json of this folder.
// It returns what could not be compared.
func (p *program) compare(ctx context.Context, f *flags, c run.Config, v *visit, r *report.Report) (missing []string, err error) {
	var before compare.Snapshot
	b, err := p.settings(compare.File)
	if err != nil {
		return nil, err
	}
	switch {
	case f.against != "":
		if before, err = p.earlier(ctx, f, c, v); err != nil {
			return nil, err
		}
	case b != nil:
		if before, err = compare.Read(b); err != nil {
			return nil, wrong("%s: %s", compare.File, err)
		}
		if !v.target.folder && before.Name != p.hide(v.facts.Server.Name) {
			return nil, nil // another server
		}
	default:
		return nil, nil
	}
	if !v.listed() {
		return []string{"Nobody knows what changed since the earlier version, because the tools were not seen."}, nil
	}
	now, err := v.snapshot(p.hider())
	if err != nil {
		return nil, err
	}
	changes := compare.Compare(ctx, before, now)
	r.AddChanges(changes)
	for i := range r.Findings {
		if x := &r.Findings[i]; x.Kind == report.Breaking && f.against == "" {
			x.Fix += " If it is wanted, run mcplibrary snapshot and commit the file."
		}
	}
	if names := changes.Partly; names != nil {
		more := ""
		if len(names) > 5 {
			more = fmt.Sprintf(" and %d more", len(names)-5)
			names = names[:5]
		}
		missing = append(missing, "Not everything was compared with the earlier version, because these tools have very large definitions: "+strings.Join(names, ", ")+more+".")
	}
	old := v.facts
	old.Tools = before.List()
	found := check.Evaluate(&old, check.ServerPart)
	r.Moved(report.New("", &old, found, c.Targets, c.FailOn))
	return missing, nil
}

// packageOf reads npm:name or pypi:name of --against.
func packageOf(against string) (registry, name string, ok bool) {
	registry, name, _ = strings.Cut(against, ":")
	return registry, name, registry == "npm" || registry == "pypi"
}

// earlier reads the version that --against names.
func (p *program) earlier(ctx context.Context, f *flags, c run.Config, v *visit) (compare.Snapshot, error) {
	what := f.against
	registry, name, isPackage := packageOf(what)
	switch {
	case strings.HasPrefix(what, "https://"), strings.HasPrefix(what, "http://"):
		opts := p.options
		opts.AllowLocal, opts.Offline = true, true
		if sameOrigin(what, v.target.input.Endpoint) {
			opts.AccessToken = v.token
		}
		return p.ask(ctx, what, opts)
	case isPackage:
		in, err := collect.ParseTarget(what)
		if err != nil || in.Package == "" {
			return compare.Snapshot{}, wrong("--against %s: write it like npm:name@1.2.3", what)
		}
		args := []string{"npx", "-y", name}
		if registry == "pypi" {
			args = []string{"uvx", name}
		}
		opts := p.options
		if opts.Command, err = p.outside(args, c.Env); err != nil {
			return compare.Snapshot{}, wrong("%s", err)
		}
		// Files of the tested folder, such as .npmrc, must not decide what is downloaded.
		if opts.Command.Dir, err = os.MkdirTemp("", "mcplibrary"); err != nil {
			return compare.Snapshot{}, err
		}
		defer func() { _ = os.RemoveAll(opts.Command.Dir) }()
		return p.ask(ctx, "", opts)
	}
	path := what
	if !filepath.IsAbs(path) {
		path = filepath.Join(p.dir, path)
	}
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && !f.branch { //nolint:gosec // the person names the file
		b, err := os.ReadFile(path) //nolint:gosec // the person names the file
		if err != nil {
			return compare.Snapshot{}, wrong("%s", err)
		}
		s, err := compare.Read(b)
		if err != nil {
			return s, wrong("%s: %s", what, err)
		}
		return s, nil
	}
	b, err := p.atRef(ctx, what)
	if err != nil {
		return compare.Snapshot{}, err
	}
	s, err := compare.Read(b)
	if err != nil {
		return s, wrong("%s in %s: %s", compare.File, what, err)
	}
	return s, nil
}

func sameOrigin(a, b string) bool {
	x, errX := url.Parse(a)
	y, errY := url.Parse(b)
	return errX == nil && errY == nil && x.Scheme == y.Scheme && x.Host == y.Host
}

func (p *program) ask(ctx context.Context, endpoint string, opts collect.Options) (compare.Snapshot, error) {
	conn, err := collect.Open(ctx, endpoint, opts)
	if err != nil {
		return compare.Snapshot{}, failed(exitNoServer, "The earlier version did not answer: %s", err)
	}
	defer conn.Close(ctx)
	tools, prompts, err := conn.Lists(ctx)
	if err != nil {
		return compare.Snapshot{}, failed(exitNoServer, "The earlier version did not list its tools: %s", err)
	}
	return compare.New(conn.Name, conn.Version, tools, prompts, nil, p.hider())
}

// atRef reads mcp-tools.json of a tag or branch. A branch that was never checked out here is looked for at origin.
func (p *program) atRef(ctx context.Context, ref string) ([]byte, error) {
	for _, name := range []string{ref, "origin/" + ref} {
		hash, err := p.git(ctx, "rev-parse", "--verify", "--quiet", "--end-of-options", name+"^{commit}")
		if err != nil {
			continue
		}
		b, err := p.git(ctx, "cat-file", "blob", strings.TrimSpace(string(hash))+":./"+compare.File)
		if err != nil {
			return nil, wrong("%s has no %s yet. Write it once with mcplibrary snapshot and commit it", ref, compare.File)
		}
		return b, nil
	}
	if _, err := exec.LookPath("git"); err != nil {
		return nil, wrong("--against %s: there is no such file, and git was not found to look for a tag or branch", ref)
	}
	return nil, wrong("--against %s: there is no such file, tag or branch", ref)
}

// git only reads what is there. The settings of the repository can name programs, for example for a download, and it may be of a stranger.
func (p *program) git(ctx context.Context, args ...string) ([]byte, error) {
	program, err := p.outside([]string{"git"}, map[string]string{"GIT_NO_LAZY_FETCH": "1", "GIT_ALLOW_PROTOCOL": ""})
	if err != nil {
		return nil, err
	}
	safe := []string{"-c", "safe.bareRepository=explicit", "-c", "core.fsmonitor=false", "-c", "core.sshCommand=false"}
	c := exec.CommandContext(ctx, program.Args[0], append(safe, args...)...) //nolint:gosec // fixed commands; a name from outside stands after --end-of-options
	c.Dir = p.dir
	c.Env = program.Env
	return c.Output()
}

func (p *program) useBaseline(r *report.Report) error {
	b, err := p.settings(report.BaselineFile)
	if b == nil {
		return err
	}
	known, err := report.ReadBaseline(b)
	if err != nil {
		return wrong("%s", err)
	}
	r.Use(known)
	r.Finish()
	return nil
}

func (p *program) baseline(f *flags, r *report.Report) error {
	if r.Missing != nil {
		for _, line := range r.Missing {
			p.say("%s", line)
		}
		return failure{exitNoServer, "Nothing was written"}
	}
	next := r.Open()
	b, err := p.settings(report.BaselineFile)
	if err != nil {
		return err
	}
	if b != nil && !f.fresh {
		known, err := report.ReadBaseline(b)
		if err != nil {
			return wrong("%s", err)
		}
		next = r.Still(known)
		fresh := 0
		for _, k := range r.Open().Findings {
			if !slices.Contains(known.Findings, k) {
				fresh++
			}
		}
		p.say("%d fixed and taken out.", len(known.Findings)-len(next.Findings))
		if fresh > 0 {
			p.say("%d are new and stay open. mcplibrary baseline --new takes them in as well.", fresh)
		}
	}
	if err := p.save(report.BaselineFile, next.JSON()); err != nil {
		return err
	}
	p.say("Findings in %s: %d. Safety, breaking changes and your own tests are never among them.", report.BaselineFile, len(next.Findings))
	return nil
}

func (p *program) save(name string, b []byte) error {
	path := filepath.Join(p.dir, name)
	// A link in the folder of a stranger could lead to any file of the person.
	if info, err := os.Lstat(path); err == nil && !info.Mode().IsRegular() {
		return wrong("%s is a link or no file, so it is not written", name)
	}
	if err := os.WriteFile(path, b, 0o644); err != nil { //nolint:gosec // a file of the project that is committed
		return wrong("%s", err)
	}
	return nil
}

func (p *program) snapshot(ctx context.Context, f *flags) error {
	c, err := p.config()
	if err != nil {
		return err
	}
	t, err := p.find(ctx, f, c.Env)
	if err != nil {
		return err
	}
	f.offline = true
	_, tokens, err := p.tokens(ctx, f, c, t, false)
	if err != nil {
		return err
	}
	v, err := p.visit(ctx, f, t, "", tokens[0]) // check compares the file with the first login
	if err != nil {
		return err
	}
	s, err := v.snapshot(p.hider())
	if err != nil {
		return err
	}
	b, err := s.JSON()
	if err != nil {
		return err
	}
	if err := p.save(compare.File, b); err != nil {
		return err
	}
	p.say("Tools in %s: %d, of version %s. Commit it, and every pull request shows what changes for your users.", compare.File, len(s.Tools), check.Clean(s.Version, 40))
	return nil
}

func (p *program) init(ctx context.Context, f *flags) error {
	if p.file(run.File) != nil {
		return wrong("%s is there already", run.File)
	}
	t, err := p.find(ctx, f, nil)
	if err != nil {
		return err
	}
	f.offline = true
	_, tokens, err := p.tokens(ctx, f, run.Config{}, t, false)
	if err != nil {
		return err
	}
	v, err := p.visit(ctx, f, t, "", tokens[0])
	if err != nil {
		return err
	}
	s, err := v.snapshot(p.hider())
	if err != nil {
		return err
	}
	if err := p.save(run.File, run.Propose(s.List())); err != nil {
		return err
	}
	if !slices.ContainsFunc(s.List(), check.Tool.OnlyReads) {
		p.say("%s is written, without proposals for your own tests, because no tool says that it only reads. Set readOnlyHint, delete the file and run init again.", run.File)
		return nil
	}
	p.say("%s holds proposals for your own tests. All are switched off until you have read them.", run.File)
	return nil
}

// write shows the result in the wanted form.
func (p *program) write(f *flags, r *report.Report) error {
	var b bytes.Buffer
	if err := p.render(&b, f, r); err != nil {
		return err
	}
	if _, err := p.out.Write(b.Bytes()); err != nil {
		return err
	}
	if r.Exit != 0 && (f.format != "terminal" || f.name == "fix-list") {
		return failure{r.Exit, ""}
	}
	if r.Exit != 0 {
		return failure{r.Exit, fmt.Sprintf("exit code %d", r.Exit)}
	}
	return nil
}

func (p *program) render(b *bytes.Buffer, f *flags, r *report.Report) error {
	again := "mcplibrary check"
	if f.name == "connect" {
		again = "mcplibrary connect"
	}
	command := again
	for _, option := range []struct{ name, value string }{{"--against", f.against}, {"--fail-on", f.failOn}, {"--send", strings.Join(f.send, ",")}} {
		if option.value != "" {
			again += " " + option.name + " " + quoted(check.Clean(option.value, 1000))
		}
	}
	if f.offline && f.name != "connect" { // which asks nobody else anyway
		again += " --offline"
	}
	if f.yes {
		again += " --yes"
	}
	switch {
	case f.command:
		for i, a := range append([]string{"--"}, f.target...) {
			if strings.Contains(a, "://") {
				a = check.Clean(a, 1000) // without a key in it
			}
			if again += " "; i == 0 {
				again += a
			} else {
				again += quoted(a)
			}
		}
	case len(f.target) > 0:
		again += " " + quoted(check.Clean(f.target[0], 1000))
	}
	again = p.hide(again)
	if f.name == "fix-list" && f.format != "json" {
		r.FixList(b, again)
		return nil
	}
	switch f.format {
	case "json":
		return r.JSON(b)
	case "sarif":
		return r.SARIF(b, p.anywhere())
	case "junit":
		return r.JUnit(b)
	case "markdown":
		r.Markdown(b)
		return nil
	}
	r.Terminal(b, report.Style{Colour: p.colour, Verbose: f.verbose, Again: command + " --verbose" + strings.TrimPrefix(again, command)})
	return nil
}

var plainWord = regexp.MustCompile(`^[A-Za-z0-9_@%+=:,./-]+$`)

// quoted writes an argument so that a shell takes it as one.
func quoted(s string) string {
	if plainWord.MatchString(s) {
		return s
	}
	return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
}

// anywhere names a file for findings about the server as a whole.
func (p *program) anywhere() string {
	for _, name := range []string{"server.json", "package.json", "pyproject.toml", "go.mod", "Cargo.toml", run.File, compare.File} {
		if _, err := os.Stat(filepath.Join(p.dir, name)); err == nil {
			return name
		}
	}
	return "README.md"
}

func (p *program) connect(ctx context.Context, f *flags) error {
	if f.command || len(f.target) == 0 {
		return wrong("mcplibrary connect needs an address, for example: mcplibrary connect https://mcp.example.com/mcp")
	}
	c, err := p.config()
	if err != nil {
		return err
	}
	if f.failOn != "" {
		c.FailOn = f.failOn
	}
	t, err := p.find(ctx, f, c.Env)
	if err != nil {
		return err
	}
	if t.input.Endpoint == "" {
		return wrong("mcplibrary connect needs the address of a server")
	}
	f.offline = true
	_, tokens, err := p.tokens(ctx, f, c, t, false)
	if err != nil {
		return err
	}
	v, err := p.visit(ctx, f, t, "", tokens[0])
	if err != nil {
		return err
	}
	web := collect.NewWeb(t.input.Endpoint, v.opts)
	r := report.New(programVersion(), &v.facts, slices.DeleteFunc(slices.Clone(v.found), func(x check.Finding) bool {
		return x.Group != rules.Connection && x.Group != rules.SignIn
	}), c.Targets, c.FailOn)
	signIn := connect.Before(ctx, web, &v.facts, v.found)
	signIn.Alone = true
	r.Server.Address = check.Clean(t.input.Endpoint, 300)
	if !v.facts.TokenRefused || !p.person { // a new sign-in may follow
		r.Missing = v.missing()
	}
	switch {
	case !v.facts.Auth.Asked && !v.facts.Auth.Published():
		p.say("The server does not ask for a sign-in.")
	case !p.person:
		if tokens[0] != "" {
			connect.Given(ctx, web, &v.facts, &signIn, tokens[0])
		} else {
			p.say("Nobody is here to sign in, so only the steps up to the sign-in page were tested. Put a token into MCPLIBRARY_TOKEN to test more.")
		}
	default:
		if err := p.signIn(ctx, f, web, v, &signIn); err != nil {
			r.Missing = append(r.Missing, "The part after the sign-in: "+check.Clean(err.Error(), 300))
		}
	}
	r.AddConnect(signIn)
	r.Ignore(c.Ignore)
	r.Missing = append(r.Missing, unregistered(r)...)
	r.Finish()
	r.Hide(p.hider())
	if f.format == "terminal" {
		for _, a := range signIn.Assistants {
			state := "works"
			if !signIn.SignedIn && !r.Server.Listed {
				state = "works up to the sign-in page"
			}
			switch {
			case a.Failed != "":
				state = "stops at " + a.Failed
			case a.Reason != "":
				state = "not tested. " + reasonText(a.Reason, false)
			}
			_, _ = fmt.Fprintf(p.out, "  %-20s %s\n", a.Title, state)
		}
		_, _ = fmt.Fprintln(p.out)
	}
	return p.write(f, r)
}

// signIn opens the browser once and tests everything that needs the sign-in.
func (p *program) signIn(ctx context.Context, f *flags, web connect.Sender, v *visit, r *connect.Report) error {
	wait, cancel := context.WithTimeout(ctx, 5*time.Minute)
	defer cancel()
	l, err := connect.SignIn(wait, web, &v.facts, r, func(address string) {
		if u, err := url.Parse(address); err == nil {
			to := "?"
			if u, err := url.Parse(v.facts.Auth.Issuer.Text("token_endpoint")); err == nil {
				to = u.Host
			}
			p.say("The sign-in page is at %s, and %s receives what you allow there. Go on only if you want to test that service. If the page you see belongs to another one, close it.",
				check.Clean(u.Host, 300), check.Clean(to, 300))
		}
		p.say("Sign in once in your browser. If no window opens, open this address:\n%s", address)
		if strings.HasPrefix(address, "https://") || strings.HasPrefix(address, "http://") {
			p.open(address)
		}
	})
	if errors.Is(err, connect.ErrNoToken) {
		return nil // that is a finding
	}
	if err != nil {
		return err
	}
	p.secrets = append(p.secrets, l.Secrets()...)
	list := func(ctx context.Context, token string) error {
		opts := v.opts
		opts.AccessToken = token
		conn, err := collect.Open(ctx, v.target.input.Endpoint, opts)
		if err != nil {
			return err
		}
		defer conn.Close(ctx)
		if _, _, err = conn.Lists(ctx); errors.Is(err, collect.ErrTooLarge) {
			return nil
		}
		return err
	}
	if f.keepLogin {
		// The test uses its sign-in up, so the one that is kept is only tried.
		connect.Token(ctx, web, &v.facts, r, l.Token, list)
		if err := p.keep(l); err != nil {
			return fmt.Errorf("the keychain did not take the sign-in, use MCPLIBRARY_TOKEN instead: %w", err)
		}
		p.say("The sign-in is in the keychain of this computer. Without --keep-login, connect also tests the renewal.")
		return nil
	}
	connect.After(ctx, web, &v.facts, r, l, list)
	p.secrets = append(p.secrets, l.Secrets()...)
	l.End(ctx, web, &v.facts)
	return nil
}
