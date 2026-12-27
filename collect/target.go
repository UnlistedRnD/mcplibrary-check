package collect

import (
	"errors"
	"net/url"
	"regexp"
	"strings"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// ErrTarget means that a text is no address, repository or package name.
var ErrTarget = errors.New("not an address, a GitHub repository or a package name")

var (
	npmName  = regexp.MustCompile(`^(@[a-z0-9~-][a-z0-9._~-]*/)?[a-z0-9~-][a-z0-9._~-]*$`)
	pypiName = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	version  = regexp.MustCompile(`^[A-Za-z0-9.+!_-]+$`)
	// A login such as user@mcp.example.com is no version: that has a digit in front, or is a word such as latest.
	pinned   = regexp.MustCompile(`@(v?[0-9]|[^.]+$)`)
	ownerAnd = regexp.MustCompile(`^[A-Za-z0-9-]+/[A-Za-z0-9._-]+$`)
)

// ParseTarget reads the one field of the audit form: an endpoint, a GitHub repository, or a package name.
func ParseTarget(s string) (Input, error) {
	s = strings.TrimSpace(s)
	if _, _, _, ok := check.GitHubRepository(s); ok {
		return Input{Repository: s}, nil
	}
	if name, ok := packagePage(s); ok {
		return Input{Package: name}, nil
	}
	if scheme, _, found := strings.Cut(s, "://"); found {
		u, err := url.Parse(s)
		if err != nil || u.Hostname() == "" || scheme != "https" && scheme != "http" {
			return Input{}, ErrTarget
		}
		return Input{Endpoint: s}, nil
	}
	if _, _, _, ok := packageName(s); ok && (strings.Contains(s, ":") || pinned.MatchString(s) || strings.HasPrefix(s, "@") || !strings.ContainsAny(s, "./")) {
		return Input{Package: s}, nil
	}
	if ownerAnd.MatchString(s) && !strings.Contains(strings.Split(s, "/")[0], ".") {
		return Input{Repository: "https://github.com/" + s}, nil
	}
	host, _, _ := strings.Cut(s, "/")
	if u, err := url.Parse("https://" + s); err == nil && strings.Contains(host, ".") && u.Hostname() != "" && !strings.ContainsAny(s, " \t\n") {
		return Input{Endpoint: "https://" + s}, nil
	}
	return Input{}, ErrTarget
}

// packagePage reads the name from the page of a package on npm or PyPI.
func packagePage(s string) (string, bool) {
	u, err := url.Parse(s)
	if err != nil {
		return "", false
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	switch strings.TrimPrefix(u.Host, "www.") {
	case "npmjs.com":
		if name, ok := strings.CutPrefix(strings.Trim(u.Path, "/"), "package/"); ok {
			name, _, _ = strings.Cut(name, "/v/")
			return "npm:" + name, npmName.MatchString(name)
		}
	case "pypi.org":
		if len(parts) >= 2 && parts[0] == "project" {
			return "pypi:" + parts[1], pypiName.MatchString(parts[1])
		}
	}
	return "", false
}

// packageName splits registry:name@version. The registry is empty when it is not named.
func packageName(s string) (registry, name, wanted string, ok bool) {
	if r, rest, found := strings.Cut(s, ":"); found {
		if r != "npm" && r != "pypi" {
			return "", "", "", false
		}
		registry, s = r, rest
	}
	name = s
	if at := strings.LastIndex(s, "@"); at > 0 {
		name, wanted = s[:at], s[at+1:]
		if !version.MatchString(wanted) {
			return "", "", "", false
		}
	}
	ok = npmName.MatchString(name) && registry != "pypi" || pypiName.MatchString(name) && registry != "npm"
	return registry, name, wanted, ok
}

// LocalEndpoint says that an address is on this computer.
func LocalEndpoint(endpoint string) bool {
	u, err := url.Parse(endpoint)
	return err == nil && loopback(u.Hostname())
}
