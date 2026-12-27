package check

import (
	"errors"
	"net/url"
	"slices"
	"strings"
	"time"
)

var packageChecks = []entry{
	{"remote_needed", PackagePart, remoteNeeded},
	{"package_found", PackagePart, packageFound},
	{"package_repo", PackagePart, packageRepo},
	{"licence", PackagePart, licence},
	{"server_json", PackagePart, serverJSON},
	{"manifest", PackagePart, manifest},
	{"alive", PackagePart, alive},
}

func remoteNeeded(f *Facts) outcome {
	if f.Endpoint == "" {
		return fail("only_local")
	}
	return pass()
}

func packageFound(f *Facts) outcome {
	p := f.Package
	switch {
	case p.Reason != "":
		return skip(p.Reason)
	case !p.Found:
		return fail("package_not_found", strings.TrimSpace(p.Name+" "+p.Version))
	}
	return pass(p.Registry + ": " + p.Name + " " + p.Version)
}

func packageRepo(f *Facts) outcome {
	named := f.Package.Repository
	if _, _, _, ok := GitHubRepository(f.Package.Homepage); named == "" && ok {
		named = f.Package.Homepage
	}
	switch {
	case f.Package.Reason != "":
		return skip(f.Package.Reason)
	case !f.Package.Found:
		return skip("package_missing")
	case named == "":
		return fail("package_without_repository", f.Package.Name)
	case f.Repo.Reason != "":
		return skip(f.Repo.Reason)
	case !f.Repo.Found:
		return fail("repository_not_found", shown(named))
	case !SameRepository(named, f.Repo.URL):
		return fail("package_names_other", "package: "+shown(named), "repository: "+shown(f.Repo.URL))
	case !slices.Contains(f.Files.Names, f.Package.Name) && !strings.Contains(f.Files.Readme, f.Package.Name):
		return fail("repository_silent", shown(f.Repo.URL), f.Package.Name)
	}
	return pass(shown(f.Repo.URL))
}

// SameRepository says that two addresses name the same repository on GitHub.
func SameRepository(a, b string) bool {
	oa, na, _, okA := GitHubRepository(a)
	ob, nb, _, okB := GitHubRepository(b)
	return okA && okB && strings.EqualFold(oa, ob) && strings.EqualFold(na, nb)
}

// GitHubRepository reads owner, name and subfolder from the forms in which a repository is written.
func GitHubRepository(s string) (owner, name, folder string, ok bool) {
	s = strings.TrimSpace(s)
	for _, cut := range []string{"git+", "github:"} {
		s = strings.TrimPrefix(s, cut)
	}
	s = strings.Replace(s, "git@github.com:", "github.com/", 1)
	if i := strings.Index(s, "://"); i >= 0 {
		s = s[i+3:]
	}
	if at := strings.Index(s, "@"); at >= 0 && at < strings.Index(s, "/") {
		s = s[at+1:]
	}
	s = strings.TrimPrefix(s, "www.")
	s, found := strings.CutPrefix(s, "github.com/")
	if !found {
		return "", "", "", false
	}
	s, _, _ = strings.Cut(s, "#")
	s, _, _ = strings.Cut(s, "?")
	parts := strings.Split(strings.Trim(s, "/"), "/")
	if len(parts) < 2 {
		return "", "", "", false
	}
	owner, name = parts[0], strings.TrimSuffix(parts[1], ".git")
	if !plainName.MatchString(owner) || !repoName.MatchString(name) {
		return "", "", "", false
	}
	if len(parts) > 4 && parts[2] == "tree" {
		folder = strings.Join(parts[4:], "/")
	}
	if strings.Contains(folder, "..") {
		folder = ""
	}
	return owner, name, folder, true
}

func licence(f *Facts) outcome {
	named := f.Package.Licence
	none := slices.Contains([]string{"UNLICENSED", "UNKNOWN", "NONE"}, strings.ToUpper(strings.TrimSpace(named)))
	switch {
	case named != "" && !none:
		return pass(named)
	case f.Repo.Licence == "NOASSERTION":
		return pass("a license file that GitHub does not recognize")
	case f.Repo.Licence != "":
		return pass(f.Repo.Licence)
	case none:
		return fail("licence_missing", "the package says "+named)
	case f.Package.Found || f.Repo.Found:
		return fail("licence_missing")
	case f.Package.Reason != "":
		return skip(f.Package.Reason)
	}
	return skip("package_missing")
}

func serverJSON(f *Facts) outcome {
	switch {
	case f.Files.ServerJSON == nil && f.Files.Reason != "":
		return skip(f.Files.Reason)
	case f.Files.ServerJSON == nil:
		return skip("no_server_json")
	}
	if err := validate("server.json", f.Files.ServerJSON); errors.Is(err, errTooBig) {
		return skip("too_large")
	} else if err != nil {
		return fail("server_json_invalid", explain(err))
	}
	return pass()
}

func manifest(f *Facts) outcome {
	switch {
	case f.Files.Manifest == nil && f.Files.Reason != "":
		return skip(f.Files.Reason)
	case f.Files.Manifest == nil:
		return skip("no_manifest")
	}
	var m struct {
		Version  string   `json:"manifest_version"`
		Old      string   `json:"dxt_version"`
		Policies []string `json:"privacy_policies"`
	}
	if !readable(Unmarshal(f.Files.Manifest, &m)) {
		return fail("manifest_invalid", "not JSON")
	}
	if m.Version == "" {
		m.Version = m.Old
	}
	if !slices.Contains([]string{"0.1", "0.2", "0.3", "0.4"}, m.Version) {
		return fail("manifest_version", m.Version)
	}
	if err := validate("manifest-"+m.Version+".json", f.Files.Manifest); errors.Is(err, errTooBig) {
		return skip("too_large")
	} else if err != nil {
		return fail("manifest_invalid", explain(err))
	}
	switch {
	case len(m.Policies) == 0 && m.Version == "0.1":
		return pass() // this version has no field for them
	case len(m.Policies) == 0:
		return fail("manifest_without_privacy")
	case slices.ContainsFunc(m.Policies, func(p string) bool { return !webAddress(p) }):
		var seen evidence
		for _, p := range m.Policies {
			seen.add(shown(p))
		}
		return fail("manifest_privacy_not_https").with(seen)
	}
	return pass()
}

// webAddress says that a text is an HTTPS address with a host.
func webAddress(s string) bool {
	u, err := url.Parse(s)
	return err == nil && u.Scheme == "https" && u.Hostname() != ""
}

func alive(f *Facts) outcome {
	if f.Repo.Archived {
		return fail("archived", shown(f.Repo.URL))
	}
	last := f.Package.Released
	if f.Repo.Pushed.After(last) {
		last = f.Repo.Pushed
	}
	switch {
	case last.IsZero() && f.Package.Reason != "":
		return skip(f.Package.Reason)
	case last.IsZero():
		return skip("not_measured")
	case last.Before(f.Now.AddDate(-1, 0, 0)):
		return fail("no_change", last.Format(time.DateOnly))
	}
	return pass(last.Format(time.DateOnly))
}
