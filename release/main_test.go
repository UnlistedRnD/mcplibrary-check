package main

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"testing"
)

func TestPackages(t *testing.T) {
	t.Chdir(t.TempDir())
	program := []byte("the program")
	b, err := pack([]file{{"mcplibrary", 0o755, program}})
	if err != nil {
		t.Fatal(err)
	}
	z, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	h, err := tar.NewReader(z).Next()
	if err != nil || h.Name != "mcplibrary" || h.Mode != 0o755 {
		t.Error(h, err)
	}

	if err := wheel(platforms[0], "1.2.3", "mcplibrary", program, []byte("read me"), []byte("licence"), []byte("others")); err != nil {
		t.Fatal(err)
	}
	w, err := zip.OpenReader("dist/pypi/mcplibrary-1.2.3-py3-none-macosx_13_0_arm64.whl")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = w.Close() }()
	in := map[string]string{}
	for _, f := range w.File {
		if f.Flags&0x8 != 0 || len(f.Extra) > 0 {
			t.Errorf("PyPI refuses %s: flags %x, extra %x", f.Name, f.Flags, f.Extra)
		}
		r, err := f.Open()
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(r)
		in[f.Name] = string(b)
	}
	sum := sha256.Sum256(program)
	const script = "mcplibrary-1.2.3.data/scripts/mcplibrary"
	if want := script + ",sha256=" + base64.RawURLEncoding.EncodeToString(sum[:]) + ",11\n"; in[script] != string(program) || !strings.Contains(in["mcplibrary-1.2.3.dist-info/RECORD"], want) {
		t.Errorf("%v", in)
	}

	if err := npm("x", map[string]any{"name": "x"}, file{"bin/x", 0o755, program}); err != nil {
		t.Fatal(err)
	}
	var manifest map[string]any
	raw, _ := os.ReadFile("dist/npm/x/package.json")
	if err := json.Unmarshal(raw, &manifest); err != nil || manifest["scripts"] != nil || manifest["license"] != "Apache-2.0" {
		t.Errorf("%s %v", raw, err)
	}
	if manifest["author"] != author || manifest["keywords"] == nil || manifest["bugs"] == nil || !strings.HasPrefix(fmt.Sprint(manifest["homepage"]), home) {
		t.Errorf("%s", raw)
	}
	if about := in["mcplibrary-1.2.3.dist-info/METADATA"]; !strings.Contains(about, "\nKeywords: mcp,") || !strings.Contains(about, "\nAuthor: "+author) || !strings.HasSuffix(about, "\n\nread me") {
		t.Error(about)
	}
	sums := map[string]string{"darwin_arm64": "one", "darwin_amd64": "two", "linux_arm64": "three", "linux_amd64": "four"}
	f := formula("1.2.3", sums)
	if len(short) > 80 || strings.Contains(f, "  version \"") { // brew reads the version from the address
		t.Error(f)
	}
	for name, sum := range sums {
		if !strings.Contains(f, "v1.2.3/mcplibrary_"+name+".tar.gz\"\n      sha256 \""+sum+"\"") {
			t.Errorf("%s: %s", name, f)
		}
	}
}

func TestPage(t *testing.T) {
	b, err := page("[a](examples/a.py) [b](LICENSE) [c](https://x.y/z) [d](#install) [e](docs/a.md#b)", "1.2.3")
	const at = "](" + home + "/blob/v1.2.3/"
	if want := "[a" + at + "examples/a.py) [b" + at + "LICENSE) [c](https://x.y/z) [d](#install) [e" + at + "docs/a.md#b)"; err != nil || string(b) != want {
		t.Errorf("%s %v", b, err)
	}
	if _, err := page("> **Not released yet.**", "1.2.3"); err == nil {
		t.Error("a README that says it is not released was taken")
	}
}

func TestVersions(t *testing.T) {
	for v, ok := range map[string]bool{"1.2.3": true, "10.0.0": true, "v1.2.3": false, "1.2": false, "1.2.3-rc1": false, "1.2.3 -X main.x=y": false} {
		if number.MatchString(v) != ok {
			t.Error(v)
		}
	}
}

func TestLicenses(t *testing.T) {
	t.Chdir("..")
	b, err := licenses()
	if err != nil {
		t.Fatal(err)
	}
	// One library of every system, the standard library and the copied schemas.
	for _, name := range []string{"Go and golang.org/x/sys", "danieljoos/wincred", "godbus/dbus", "zalando/go-keyring", "go.yaml.in/yaml", "Schemas of the Model Context Protocol", "The MIT License", "publicsuffix.org/list"} {
		if !strings.Contains(string(b), name) {
			t.Error("missing: ", name)
		}
	}
}
