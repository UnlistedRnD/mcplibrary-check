package collect

import (
	"cmp"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"time"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// The public services that are asked about a package.
const (
	npmRegistry = "https://registry.npmjs.org/"
	pypiAPI     = "https://pypi.org/pypi/"
	osvQuery    = "https://api.osv.dev/v1/query"
	githubAPI   = "https://api.github.com/repos/"
	githubRaw   = "https://raw.githubusercontent.com/"
)

// errMissing means that a service answered that the thing does not exist.
var errMissing = errors.New("not found")

// errBusy means that a service refuses more requests for now.
var errBusy = errors.New("too many requests")

// load reads a JSON answer of a public service. A field of a wrong type stays empty.
func (a *audit) load(ctx context.Context, address string, header http.Header, into any) error {
	r, err := a.c.fetch(ctx, http.MethodGet, address, nil, header)
	if err != nil {
		return err
	}
	return decode(r, into)
}

// github asks the API of GitHub. Only these requests carry the token, never one to an address that somebody else named.
func (a *audit) github(ctx context.Context, path string, into any) error {
	if a.c.token != "" {
		r, err := a.c.fetch(ctx, http.MethodGet, githubAPI+path, nil, http.Header{"Authorization": {"Bearer " + a.c.token}})
		if err != nil {
			return err
		}
		if r.status != http.StatusUnauthorized {
			return decode(r, into)
		}
		a.c.token = "" // it has expired or was taken back; public data can be read without one
		if a.c.tokenRefused != nil {
			a.c.tokenRefused()
		}
	}
	return a.load(ctx, githubAPI+path, nil, into)
}

func decode(r answer, into any) error {
	switch r.status {
	case http.StatusOK:
	case http.StatusNotFound, http.StatusGone:
		return errMissing
	case http.StatusForbidden, http.StatusTooManyRequests:
		return errBusy
	default:
		return errors.New("unexpected answer")
	}
	var wrongType *json.UnmarshalTypeError
	if err := check.Unmarshal(r.body, into); err != nil && !errors.As(err, &wrongType) {
		return err
	}
	return nil
}

func serviceReason(ctx context.Context, err error) string {
	if errors.Is(err, errBusy) {
		return "rate_limited"
	}
	return reason(ctx, err)
}

// packages reads the repository and the published package. They lead to each other when only one is given.
func (a *audit) packages(ctx context.Context) {
	f := &a.facts
	if p := a.opts.Project; p != nil {
		f.Files, f.Package, f.Repo = p.Files, p.Package, p.Repo
		if f.Package.Name != "" {
			a.holes(ctx, &f.Package)
		}
		return
	}
	f.Repo.Reason, f.Package.Reason, f.Files.Reason, f.Files.BundleReason = "no_repository", "no_package", "no_repository", "no_bundle"
	if a.opts.Offline {
		return
	}
	if a.input.Package != "" {
		a.published(ctx, a.input.Package, false)
	}
	repository := a.input.Repository
	if repository == "" {
		repository = f.Package.Repository
	}
	declared := 0
	if repository != "" {
		declared = a.repository(ctx, repository)
	}
	if a.input.Package == "" {
		for i, name := range f.Files.Names {
			guessed := i >= declared
			if a.published(ctx, name, guessed); f.Package.Found || !guessed {
				break
			}
		}
	}
	if a.input.Endpoint == "" {
		f.Endpoint = remoteAddress(f.Files.ServerJSON)
	}
	for i, name := range f.Files.Names {
		_, f.Files.Names[i], _, _ = packageName(name)
	}
}

// published looks up a package. guessed means that the name only stands in a project file: a missing package is no fault then,
// and one that does not name this repository may belong to somebody else.
func (a *audit) published(ctx context.Context, text string, guessed bool) {
	p := &a.facts.Package
	registry, name, wanted, ok := packageName(text)
	if !ok {
		*p = check.Package{Name: check.Plain(text, 200)}
		return
	}
	var err error
	var archive string
	for _, r := range []string{"npm", "pypi"} {
		if registry != "" && registry != r {
			continue
		}
		*p = check.Package{Registry: r, Name: name, Version: wanted}
		if r == "npm" {
			archive, err = a.npm(ctx, p)
		} else {
			archive, err = a.pypi(ctx, p)
		}
		if !errors.Is(err, errMissing) {
			break
		}
	}
	switch {
	case errors.Is(err, errMissing) && guessed:
		*p = check.Package{Reason: "no_package"}
	case errors.Is(err, errMissing):
	case err != nil:
		p.Reason = serviceReason(ctx, err)
	case guessed && !check.SameRepository(p.Repository, a.facts.Repo.URL):
		*p = check.Package{Reason: "other_package"}
	default:
		p.Found = true
		a.holes(ctx, p)
		a.archive(ctx, archive)
	}
}

// Loose reads a value that some packages write as a text and others as an object with one field.
func Loose(raw json.RawMessage, field string) string {
	var s string
	if check.Unmarshal(raw, &s) == nil {
		return s
	}
	var o map[string]json.RawMessage
	if check.Unmarshal(raw, &o) == nil {
		_ = check.Unmarshal(o[field], &s)
	}
	return s
}

// npm reads a package. The date is only one of several signs of life, so an error there is not worth a finding.
func (a *audit) npm(ctx context.Context, p *check.Package) (archive string, err error) {
	if !npmName.MatchString(p.Name) {
		return "", errMissing
	}
	address := npmRegistry + url.PathEscape(p.Name)
	wanted := p.Version
	if wanted == "" {
		wanted = "latest"
	}
	var v struct {
		Version    string          `json:"version"`
		Homepage   string          `json:"homepage"`
		Licence    json.RawMessage `json:"license"`
		Repository json.RawMessage `json:"repository"`
		Bugs       json.RawMessage `json:"bugs"`
		Scripts    struct {        // only these, because there can be a million others
			Before string `json:"preinstall"`
			Itself string `json:"install"`
			After  string `json:"postinstall"`
		} `json:"scripts"`
		Dist struct {
			Tarball string `json:"tarball"`
		} `json:"dist"`
	}
	if err := a.load(ctx, address+"/"+url.PathEscape(wanted), nil, &v); err != nil {
		return "", err
	}
	p.Version, p.Homepage, p.Licence = v.Version, v.Homepage, Loose(v.Licence, "type")
	p.Repository, p.Support = Loose(v.Repository, "url"), Loose(v.Bugs, "url")
	var where struct {
		Directory string `json:"directory"`
	}
	_ = check.Unmarshal(v.Repository, &where)
	p.Folder = where.Directory
	for _, script := range [][2]string{{"preinstall", v.Scripts.Before}, {"install", v.Scripts.Itself}, {"postinstall", v.Scripts.After}} {
		if script[1] != "" {
			p.InstallScripts = append(p.InstallScripts, script[0]+": "+script[1])
		}
	}
	var short struct {
		Modified time.Time `json:"modified"`
	}
	_ = a.load(ctx, address, http.Header{"Accept": {"application/vnd.npm.install-v1+json"}}, &short)
	p.Released = short.Modified
	return v.Dist.Tarball, nil
}

var (
	// otherCode is a repository on one of the other well-known hosts, codeLabel the name of a link to one on any host.
	otherCode = regexp.MustCompile(`(?i)^https?://(www\.)?(gitlab\.com|codeberg\.org|bitbucket\.org)/[^/]+/[^/]+`)
	codeLabel = regexp.MustCompile(`\b(source|sources|source ?code|code|repo|repository|git)\b`)
	onGitHub  = regexp.MustCompile(`(?i)^https?://(www\.)?github\.com(/|$)`)
)

func (a *audit) pypi(ctx context.Context, p *check.Package) (archive string, err error) {
	if !pypiName.MatchString(p.Name) {
		return "", errMissing
	}
	address := pypiAPI + url.PathEscape(p.Name)
	if p.Version != "" {
		address += "/" + url.PathEscape(p.Version)
	}
	var v struct {
		Info struct {
			Version     string            `json:"version"`
			Licence     string            `json:"license"`
			Expression  string            `json:"license_expression"`
			Files       []string          `json:"license_files"`
			Homepage    string            `json:"home_page"`
			Classifiers []string          `json:"classifiers"`
			URLs        map[string]string `json:"project_urls"`
		} `json:"info"`
		Files []struct {
			Kind     string    `json:"packagetype"`
			URL      string    `json:"url"`
			Uploaded time.Time `json:"upload_time_iso_8601"`
		} `json:"urls"`
	}
	if err := a.load(ctx, address+"/json", nil, &v); err != nil {
		return "", err
	}
	p.Version, p.Homepage, p.Licence = v.Info.Version, v.Info.Homepage, v.Info.Expression
	if p.Licence == "" {
		p.Licence, _, _ = strings.Cut(v.Info.Licence, "\n")
	}
	for _, c := range v.Info.Classifiers {
		if l, ok := strings.CutPrefix(c, "License :: "); ok && p.Licence == "" {
			p.Licence = l
		}
	}
	if p.Licence == "" && len(v.Info.Files) > 0 {
		p.Licence = v.Info.Files[0]
	}
	elsewhere := "" // code on another host, which we cannot read
	for label, address := range v.Info.URLs {
		_, _, _, github := check.GitHubRepository(address)
		switch label := strings.ToLower(label); {
		case strings.Contains(label, "issue"), strings.Contains(label, "bug"), strings.Contains(label, "support"):
			p.Support = address
		case github && (p.Repository == "" || strings.Contains(label, "source") || strings.Contains(label, "repo")):
			p.Repository = address
		case otherCode.MatchString(address), codeLabel.MatchString(label) && strings.HasPrefix(address, "https://") && !onGitHub.MatchString(address):
			elsewhere = address
		case strings.Contains(label, "home") && p.Homepage == "":
			p.Homepage = address
		}
	}
	p.Repository = cmp.Or(p.Repository, elsewhere)
	p.SourceOnly = len(v.Files) > 0
	for _, file := range v.Files {
		if file.Uploaded.After(p.Released) {
			p.Released = file.Uploaded
		}
		if file.Kind == "bdist_wheel" {
			p.SourceOnly = false
			archive = file.URL
		} else if archive == "" {
			archive = file.URL
		}
	}
	return archive, nil
}

// holes asks OSV for published vulnerabilities of exactly this version.
func (a *audit) holes(ctx context.Context, p *check.Package) {
	if a.opts.Offline {
		p.HolesReason = "offline"
		return
	}
	ecosystem := map[string]string{"npm": "npm", "pypi": "PyPI"}[p.Registry]
	body, _ := json.Marshal(map[string]any{"version": p.Version, "package": map[string]string{"name": p.Name, "ecosystem": ecosystem}})
	r, err := a.c.fetch(ctx, http.MethodPost, osvQuery, body, http.Header{"Content-Type": {"application/json"}})
	var v struct {
		Vulns []struct {
			ID        string `json:"id"`
			Summary   string `json:"summary"`
			Withdrawn string `json:"withdrawn"`
		} `json:"vulns"`
	}
	if err == nil {
		err = decode(r, &v)
	}
	if err != nil {
		p.HolesReason = serviceReason(ctx, err)
		return
	}
	for _, hole := range v.Vulns {
		if hole.Withdrawn == "" {
			p.Holes = append(p.Holes, check.Hole{ID: hole.ID, Summary: hole.Summary})
		}
	}
}

// archive reads a published package or bundle.
func (a *audit) archive(ctx context.Context, address string) {
	f := &a.facts.Files
	if address == "" {
		return
	}
	r, err := a.c.get(ctx, address)
	switch {
	case err != nil:
		f.BundleReason = reason(ctx, err)
		return
	case r.status != http.StatusOK:
		f.BundleReason = "bundle_unreadable"
		return
	}
	open := a.opts.Open
	if open == nil {
		open = func(_ context.Context, _ string, data []byte) ([]byte, []check.Secret, error) {
			return ReadArchive(data)
		}
	}
	manifest, secrets, err := open(ctx, address, r.body)
	f.Secrets = append(f.Secrets, secrets...)
	if f.Manifest == nil && IsBundle(manifest) {
		f.Manifest = manifest
	}
	switch {
	case errors.Is(err, ErrTooLarge):
		f.BundleReason = "too_large"
	case err != nil:
		f.BundleReason = "bundle_unreadable"
	default:
		f.Reason, f.BundleReason = "", ""
	}
}

// brokenBundle finds the version of a bundle in a file that is not JSON. A browser extension writes it as a number.
var brokenBundle = regexp.MustCompile(`"(manifest_version|dxt_version)"\s*:\s*"`)

// IsBundle tells the manifest of an MCP bundle from other files of the same name, such as that of a browser extension.
// A bundle that is not valid JSON is still one, so that its fault is reported.
func IsBundle(manifest []byte) bool {
	if manifest != nil && !json.Valid(manifest) {
		return brokenBundle.Match(manifest)
	}
	var m struct {
		Version string `json:"manifest_version"`
		Old     string `json:"dxt_version"`
	}
	_ = check.Unmarshal(manifest, &m)
	return m.Version != "" || m.Old != ""
}

// ownFolder reads the files of a package that is one of several in its repository, if those at the top do not name it.
func (a *audit) ownFolder(ctx context.Context, place, folder string) {
	f, p := &a.facts, &a.facts.Package
	// The package names its folder, or its homepage is that folder.
	address := f.Repo.URL + "/tree/HEAD/" + p.Folder
	if home := strings.Replace(p.Homepage, "/blob/", "/tree/", 1); p.Folder == "" && check.SameRepository(home, f.Repo.URL) {
		address = home
	}
	_, _, own, _ := check.GitHubRepository(address)
	own = strings.TrimSuffix(own, "/README.md")
	if !p.Found || folder != "" || own == "" || slices.Contains(f.Files.Names, p.Name) || strings.Contains(f.Files.Readme, p.Name) {
		return
	}
	files := map[string][]byte{}
	for _, file := range []string{"README.md", "package.json", "pyproject.toml"} {
		if r, err := a.c.get(ctx, githubRaw+place+"/HEAD/"+(&url.URL{Path: own}).EscapedPath()+"/"+file); err == nil && r.status == http.StatusOK {
			files[file] = r.body
		}
	}
	more, _ := names(files)
	f.Files.Names = append(f.Files.Names, more...)
	f.Files.Readme = cmp.Or(string(files["README.md"]), f.Files.Readme)
}

var tomlName = regexp.MustCompile(`(?m)^\[project\]\s*$(?:\n[^\[].*|\n)*?\nname\s*=\s*["']([^"']+)["']`)

// repository reads the data and a few files. The files come from another host, which may still answer when the first one refuses.
// It returns how many of the package names are declared in server.json; the others are guesses.
func (a *audit) repository(ctx context.Context, address string) (declared int) {
	f := &a.facts
	owner, name, folder, ok := check.GitHubRepository(address)
	if !ok {
		f.Repo.Reason = "other_host"
		return 0
	}
	place := url.PathEscape(owner) + "/" + url.PathEscape(name)
	f.Repo = check.Repo{URL: "https://github.com/" + owner + "/" + name}
	var v struct {
		Archived bool      `json:"archived"`
		Pushed   time.Time `json:"pushed_at"`
		Licence  struct {
			ID string `json:"spdx_id"`
		} `json:"license"`
	}
	err := a.github(ctx, place, &v)
	if errors.Is(err, errMissing) {
		return 0
	}
	if err != nil {
		f.Repo.Reason = serviceReason(ctx, err)
	} else {
		f.Repo.Found, f.Repo.Archived, f.Repo.Pushed, f.Repo.Licence = true, v.Archived, v.Pushed, v.Licence.ID
	}
	raw := githubRaw + place + "/HEAD/"
	if folder != "" {
		raw += (&url.URL{Path: folder}).EscapedPath() + "/"
	}
	files := map[string][]byte{}
	for _, file := range []string{"server.json", "manifest.json", "README.md", "package.json", "pyproject.toml"} {
		r, err := a.c.get(ctx, raw+file)
		if err != nil {
			f.Files.Reason = reason(ctx, err)
			return 0
		}
		if r.status != http.StatusOK {
			continue
		}
		files[file] = r.body
		if kind := check.FindSecret(string(r.body)); kind != "" {
			f.Files.Secrets = append(f.Files.Secrets, check.Secret{File: file, Kind: kind})
		}
	}
	f.Files.Reason = ""
	f.Files.ServerJSON, f.Files.Readme = files["server.json"], string(files["README.md"])
	if IsBundle(files["manifest.json"]) {
		f.Files.Manifest = files["manifest.json"]
	}
	f.Files.Names, declared = names(files)
	a.ownFolder(ctx, place, folder)
	a.release(ctx, place)
	return declared
}

// names returns the packages that the project files name, as registry:name@version. The first ones are declared in server.json.
func names(files map[string][]byte) (out []string, declared int) {
	var server struct {
		Packages []struct {
			Registry   string `json:"registryType"`
			Identifier string `json:"identifier"`
			Version    string `json:"version"`
		} `json:"packages"`
	}
	_ = check.Unmarshal(small(files["server.json"]), &server)
	for _, p := range server.Packages {
		name := p.Registry + ":" + p.Identifier
		if p.Version != "" {
			name += "@" + p.Version
		}
		if _, _, _, ok := packageName(name); ok {
			out = append(out, name)
		}
	}
	declared = len(out)
	var node struct {
		Name    string `json:"name"`
		Private bool   `json:"private"`
	}
	_ = check.Unmarshal(files["package.json"], &node)
	if npmName.MatchString(node.Name) && !node.Private {
		out = append(out, "npm:"+node.Name)
	}
	if m := tomlName.FindSubmatch(files["pyproject.toml"]); m != nil && pypiName.Match(m[1]) {
		out = append(out, "pypi:"+string(m[1]))
	}
	return out, declared
}

// release reads the bundle of the newest release, if there is one.
func (a *audit) release(ctx context.Context, place string) {
	var v struct {
		Assets []struct {
			Name string `json:"name"`
			URL  string `json:"browser_download_url"`
		} `json:"assets"`
	}
	if a.github(ctx, place+"/releases/latest", &v) != nil {
		return
	}
	for _, asset := range v.Assets {
		if strings.HasSuffix(asset.Name, ".mcpb") || strings.HasSuffix(asset.Name, ".dxt") {
			a.archive(ctx, asset.URL)
			return
		}
	}
}

// small leaves out a server.json that is far too large, because its values need much more memory than its text.
func small(serverJSON []byte) []byte {
	if len(serverJSON) > maxDocument {
		return nil
	}
	return serverJSON
}

// remoteAddress returns the first remote server of a server.json that has no variables in its address.
func remoteAddress(serverJSON []byte) string {
	var v struct {
		Remotes []struct {
			Kind string `json:"type"`
			URL  string `json:"url"`
		} `json:"remotes"`
	}
	_ = check.Unmarshal(small(serverJSON), &v)
	i := slices.IndexFunc(v.Remotes, func(r struct {
		Kind string `json:"type"`
		URL  string `json:"url"`
	}) bool {
		return strings.HasPrefix(r.URL, "https://") && !strings.Contains(r.URL, "{")
	})
	if i < 0 {
		return ""
	}
	return v.Remotes[i].URL
}

// bundledTools returns the tool list that a few bundles carry with full definitions.
func bundledTools(manifest []byte) []byte {
	var v struct {
		Meta struct {
			Windows struct {
				Responses map[string]json.RawMessage `json:"static_responses"`
			} `json:"com.microsoft.windows"`
		} `json:"_meta"`
	}
	_ = check.Unmarshal(manifest, &v)
	return v.Meta.Windows.Responses["tools/list"]
}
