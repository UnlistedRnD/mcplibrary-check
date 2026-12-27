// Command release builds everything that is published, into the folder dist: the program for six systems, the packages for npm and PyPI and the formula for Homebrew.
// It uploads nothing. Run it as: go run ./release 1.0.0
package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/crc32"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
)

type platform struct {
	os, arch string
	// How npm and Python call it.
	npm, wheel string
}

var platforms = []platform{
	{"darwin", "arm64", "darwin-arm64", "macosx_13_0_arm64"},
	{"darwin", "amd64", "darwin-x64", "macosx_13_0_x86_64"},
	{"linux", "amd64", "linux-x64", "manylinux_2_17_x86_64.manylinux2014_x86_64.musllinux_1_1_x86_64"},
	{"linux", "arm64", "linux-arm64", "manylinux_2_17_aarch64.manylinux2014_aarch64.musllinux_1_1_aarch64"},
	{"windows", "amd64", "win32-x64", "win_amd64"},
	{"windows", "arm64", "win32-arm64", "win_arm64"},
}

const (
	about  = "Test an MCP server: can people connect, would the directories take it, did something break"
	short  = "Test an MCP server before its users or a directory find the problem" // Homebrew takes 80 characters
	home   = "https://github.com/UnlistedRnD/mcplibrary-check"
	author = "Unlisted R&D"
	dist   = "dist"
	// The licenses of what is compiled into the program ask that their texts come with it.
	notices = "THIRD_PARTY_LICENSES"
)

// keywords are how people look for it on npm and PyPI.
var keywords = []string{"mcp", "mcp-server", "model-context-protocol", "claude", "claude-code", "chatgpt", "cursor", "ai-agents", "testing", "linter", "validator", "oauth", "ci", "github-actions", "cli"}

// number is what npm, Python and Go all read as the same version.
var number = regexp.MustCompile(`^[0-9]+\.[0-9]+\.[0-9]+$`)

func main() {
	if len(os.Args) != 2 || !number.MatchString(os.Args[1]) {
		fmt.Fprintln(os.Stderr, "usage: go run ./release 1.0.0")
		os.Exit(3)
	}
	if err := build(os.Args[1]); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}

type file struct {
	name string
	mode int64
	body []byte
}

func build(version string) error {
	if err := os.RemoveAll(dist); err != nil {
		return err
	}
	licence, err := os.ReadFile("LICENSE")
	if err != nil {
		return err
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		return err
	}
	if readme, err = page(string(readme), version); err != nil {
		return err
	}
	others, err := licenses()
	if err != nil {
		return err
	}
	if err := write(notices, others, 0o644); err != nil {
		return err
	}
	sums := map[string]string{}
	var list strings.Builder
	optional := map[string]string{}
	for _, p := range platforms {
		name := "mcplibrary"
		if p.os == "windows" {
			name += ".exe"
		}
		program, err := compile(p, version)
		if err != nil {
			return err
		}
		archive := fmt.Sprintf("mcplibrary_%s_%s.tar.gz", p.os, p.arch)
		b, err := pack([]file{{name, 0o755, program}, {"LICENSE", 0o644, licence}, {notices, 0o644, others}, {"README.md", 0o644, readme}})
		if err != nil {
			return err
		}
		if err := write(archive, b, 0o644); err != nil {
			return err
		}
		sum := sha256.Sum256(b)
		sums[p.os+"_"+p.arch] = hex.EncodeToString(sum[:])
		fmt.Fprintf(&list, "%x  %s\n", sum, archive)

		node, cpu, _ := strings.Cut(p.npm, "-")
		optional["@mcplibrary/check-"+p.npm] = version
		if err := npm("check-"+p.npm, map[string]any{"name": "@mcplibrary/check-" + p.npm, "version": version, "description": about + " (" + p.npm + ")",
			"os": []string{node}, "cpu": []string{cpu}}, file{"bin/" + name, 0o755, program}, file{"README.md", 0o644, []byte(part(p))}, file{"LICENSE", 0o644, licence}, file{notices, 0o644, others}); err != nil {
			return err
		}
		if err := wheel(p, version, name, program, readme, licence, others); err != nil {
			return err
		}
	}
	if err := npm("mcplibrary", map[string]any{"name": "mcplibrary", "version": version, "description": about, "bin": map[string]string{"mcplibrary": "bin/mcplibrary.js"},
		"engines": map[string]string{"node": ">=18"}, "optionalDependencies": optional},
		file{"bin/mcplibrary.js", 0o755, []byte(launcher)}, file{"README.md", 0o644, readme}, file{"LICENSE", 0o644, licence}); err != nil {
		return err
	}
	if err := write("checksums.txt", []byte(list.String()), 0o644); err != nil {
		return err
	}
	return write("mcplibrary.rb", []byte(formula(version, sums)), 0o644)
}

var link = regexp.MustCompile(`\]\(([^):#]+)(#[^)]*)?\)`)

// page is the README as npm and PyPI show it, where a link to a file of the repository would lead nowhere.
func page(readme, version string) ([]byte, error) {
	if strings.Contains(strings.ToLower(readme), "not released") {
		return nil, errors.New("README.md still says that this is not released")
	}
	return []byte(link.ReplaceAllString(readme, "]("+home+"/blob/v"+version+"/$1$2)")), nil
}

// part is the README of a package that only holds the program for one system.
func part(p platform) string {
	return "# @mcplibrary/check-" + p.npm + "\n\nThe program of [mcplibrary](https://www.npmjs.com/package/mcplibrary) for " + p.npm + ". npm installs it by itself, so there is no need to name it.\n\n" +
		"```sh\nnpx mcplibrary check https://mcp.example.com/mcp\n```\n\nIt tests an MCP server: can people connect, would the directories of Claude and ChatGPT take it, did something break. How to use it: " + home + "\n"
}

// licenses collects the texts of every library in the program, on any system, and of the copied schemas.
func licenses() ([]byte, error) {
	names := map[string][]string{} // text to the names it holds for
	for _, p := range platforms {
		c := exec.CommandContext(context.Background(), "go", "list", "-deps", "-f", "{{with .Module}}{{if not .Main}}{{.Path}}\t{{.Version}}\t{{.Dir}}{{end}}{{end}}", "./cmd/mcplibrary")
		c.Env = append(os.Environ(), "CGO_ENABLED=0", "GOOS="+p.os, "GOARCH="+p.arch)
		c.Stderr = os.Stderr
		list, err := c.Output()
		if err != nil {
			return nil, err
		}
		for line := range strings.Lines(string(list)) {
			f := strings.Split(strings.TrimSpace(line), "\t")
			if len(f) != 3 {
				continue
			}
			text, err := os.ReadFile(filepath.Join(f[2], "LICENSE"))
			if err != nil {
				return nil, err
			}
			if notice, err := os.ReadFile(filepath.Join(f[2], "NOTICE")); err == nil {
				text = slices.Concat(text, []byte("\n"), notice)
			}
			name := f[0] + " " + f[1]
			if f[0] == "golang.org/x/sys" { // The standard library has the same license and the same authors.
				name = "Go and " + name
			}
			if !slices.Contains(names[string(text)], name) {
				names[string(text)] = append(names[string(text)], name)
			}
		}
	}
	schemas, err := os.ReadFile("schemas/LICENSE")
	if err != nil {
		return nil, err
	}
	names[string(schemas)] = []string{"Schemas of the Model Context Protocol"}
	names["Part of golang.org/x/net/publicsuffix. This data is under the Mozilla Public License 2.0, https://mozilla.org/MPL/2.0/.\nIts source is at https://publicsuffix.org/list/ and https://github.com/publicsuffix/list."] = []string{"Public Suffix List"}
	var parts []string
	for text, of := range names {
		slices.Sort(of)
		parts = append(parts, strings.Join(of, "\n")+"\n\n"+strings.TrimSpace(text)+"\n")
	}
	slices.Sort(parts)
	return []byte("This program contains the following works of others.\n\n" + strings.Join(parts, "\n"+strings.Repeat("-", 80)+"\n\n")), nil
}

func write(name string, b []byte, mode os.FileMode) error {
	path := filepath.Join(dist, name)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil { //nolint:gosec // everything here is published
		return err
	}
	return os.WriteFile(path, b, mode) //nolint:gosec // names from this file
}

// compile leaves out paths and dates, so that everybody can build the same file again.
func compile(p platform, version string) ([]byte, error) {
	out := filepath.Join(dist, "bin", p.os+"_"+p.arch)
	c := exec.Command("go", "build", "-trimpath", "-buildvcs=false", "-ldflags", "-s -w -buildid= -X main.version="+version, "-o", out, "./cmd/mcplibrary") //nolint:gosec,noctx // fixed words and a checked version
	c.Env = append(os.Environ(), "GOOS="+p.os, "GOARCH="+p.arch, "CGO_ENABLED=0")
	c.Stderr = os.Stderr
	if err := c.Run(); err != nil {
		return nil, fmt.Errorf("%s %s: %w", p.os, p.arch, err)
	}
	return os.ReadFile(out) //nolint:gosec // the file from the line above
}

func pack(files []file) ([]byte, error) {
	var b bytes.Buffer
	z := gzip.NewWriter(&b)
	t := tar.NewWriter(z)
	for _, f := range files {
		if err := t.WriteHeader(&tar.Header{Name: f.name, Mode: f.mode, Size: int64(len(f.body)), Format: tar.FormatUSTAR}); err != nil {
			return nil, err
		}
		if _, err := t.Write(f.body); err != nil {
			return nil, err
		}
	}
	if err := t.Close(); err != nil {
		return nil, err
	}
	if err := z.Close(); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

// npm writes the folder of a package. Nothing in it runs on installation.
func npm(folder string, manifest map[string]any, files ...file) error {
	manifest["license"], manifest["homepage"], manifest["author"], manifest["keywords"] = "Apache-2.0", home+"#readme", author, keywords
	manifest["bugs"] = map[string]string{"url": home + "/issues"}
	manifest["repository"] = map[string]string{"type": "git", "url": "git+" + home + ".git"}
	manifest["publishConfig"] = map[string]any{"access": "public", "provenance": true}
	b, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	for _, f := range append(files, file{"package.json", 0o644, append(b, '\n')}) {
		if err := write(filepath.Join("npm", folder, f.name), f.body, os.FileMode(f.mode)); err != nil { //nolint:gosec // small constants
			return err
		}
	}
	return nil
}

// launcher starts the program of this system with the same input, output and exit code.
const launcher = `#!/usr/bin/env node
"use strict";
const { spawn } = require("node:child_process");

const name = "@mcplibrary/check-" + process.platform + "-" + process.arch;
let program;
try {
  program = require.resolve(name + "/bin/mcplibrary" + (process.platform === "win32" ? ".exe" : ""));
} catch {
  console.error("mcplibrary has no program for " + process.platform + " " + process.arch + ", or it was installed without optional dependencies (" + name + ").");
  process.exit(2);
}
const child = spawn(program, process.argv.slice(2), { stdio: "inherit" });
for (const signal of ["SIGINT", "SIGTERM"]) process.on(signal, () => child.kill(signal));
child.on("error", (e) => { console.error(e.message); process.exit(2); });
child.on("exit", (code) => process.exit(code === null ? 2 : code));
`

const classifiers = `Classifier: Development Status :: 5 - Production/Stable
Classifier: Environment :: Console
Classifier: Intended Audience :: Developers
Classifier: Operating System :: MacOS
Classifier: Operating System :: Microsoft :: Windows
Classifier: Operating System :: POSIX :: Linux
Classifier: Programming Language :: Go
Classifier: Topic :: Software Development :: Quality Assurance
Classifier: Topic :: Software Development :: Testing
`

// wheel writes a Python package that holds nothing but the program.
func wheel(p platform, version, name string, program, readme, licence, others []byte) error {
	info := "mcplibrary-" + version + ".dist-info/"
	var tags strings.Builder
	for tag := range strings.SplitSeq(p.wheel, ".") {
		fmt.Fprintf(&tags, "Tag: py3-none-%s\n", tag)
	}
	files := []file{
		{"mcplibrary-" + version + ".data/scripts/" + name, 0o755, program},
		{info + "METADATA", 0o644, []byte("Metadata-Version: 2.4\nName: mcplibrary\nVersion: " + version + "\nSummary: " + about + "\nAuthor: " + author + "\nKeywords: " + strings.Join(keywords, ",") + "\nLicense-Expression: Apache-2.0\nLicense-File: LICENSE\nLicense-File: " + notices + "\n" +
			classifiers + "Project-URL: Homepage, " + home + "\nProject-URL: Source, " + home + "\nProject-URL: Issues, " + home + "/issues\nProject-URL: Changelog, " + home + "/releases\nDescription-Content-Type: text/markdown\n\n" + string(readme))},
		{info + "WHEEL", 0o644, []byte("Wheel-Version: 1.0\nGenerator: mcplibrary\nRoot-Is-Purelib: false\n" + tags.String())},
		{info + "licenses/LICENSE", 0o644, licence},
		{info + "licenses/" + notices, 0o644, others},
	}
	var record strings.Builder
	for _, f := range files {
		sum := sha256.Sum256(f.body)
		fmt.Fprintf(&record, "%s,sha256=%s,%d\n", f.name, base64.RawURLEncoding.EncodeToString(sum[:]), len(f.body))
	}
	fmt.Fprintf(&record, "%sRECORD,,\n", info)
	var b bytes.Buffer
	z := zip.NewWriter(&b)
	for _, f := range append(files, file{info + "RECORD", 0o644, []byte(record.String())}) {
		// Sizes and checksum stand before the contents: PyPI refuses a zip that has them behind ("data descriptor").
		var packed bytes.Buffer
		c, _ := flate.NewWriter(&packed, flate.DefaultCompression) // fails only for an unknown level
		if _, err := c.Write(f.body); err != nil {
			return err
		}
		if err := c.Close(); err != nil {
			return err
		}
		h := &zip.FileHeader{Name: f.name, Method: zip.Deflate, ModifiedDate: 1<<5 | 1, CRC32: crc32.ChecksumIEEE(f.body), //nolint:staticcheck // 1 January 1980; CreateRaw does not read Modified
			CompressedSize64: uint64(packed.Len()), UncompressedSize64: uint64(len(f.body))} //nolint:gosec // lengths
		h.SetMode(os.FileMode(f.mode)) //nolint:gosec // small constants
		w, err := z.CreateRaw(h)
		if err != nil {
			return err
		}
		if _, err := w.Write(packed.Bytes()); err != nil {
			return err
		}
	}
	if err := z.Close(); err != nil {
		return err
	}
	return write(filepath.Join("pypi", "mcplibrary-"+version+"-py3-none-"+p.wheel+".whl"), b.Bytes(), 0o644)
}

func formula(version string, sums map[string]string) string {
	part := func(system, arch string) string {
		return fmt.Sprintf("      url \"%s/releases/download/v%s/mcplibrary_%s_%s.tar.gz\"\n      sha256 \"%s\"\n", home, version, system, arch, sums[system+"_"+arch])
	}
	return `class Mcplibrary < Formula
  desc "` + short + `"
  homepage "` + home + `"
  license "Apache-2.0"

  on_macos do
    on_arm do
` + part("darwin", "arm64") + `    end
    on_intel do
` + part("darwin", "amd64") + `    end
  end

  on_linux do
    on_arm do
` + part("linux", "arm64") + `    end
    on_intel do
` + part("linux", "amd64") + `    end
  end

  def install
    bin.install "mcplibrary"
  end

  test do
    assert_match version.to_s, shell_output("#{bin}/mcplibrary version")
  end
end
`
}
