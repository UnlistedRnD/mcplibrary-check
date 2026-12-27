package report

import (
	"bytes"
	"io/fs"
	"path/filepath"
	"slices"
	"strings"
)

var sources = []string{".ts", ".tsx", ".mts", ".js", ".mjs", ".cjs", ".jsx", ".py", ".go", ".rs", ".java", ".kt", ".cs", ".rb", ".php", ".swift", ".ex"}

var skipped = []string{"node_modules", "vendor", "dist", "build", "out", "target", "venv", "coverage", "testdata", "test", "tests", "__pycache__"}

// Locate finds the line where a tool gets its name, as well as a text search can. Without a hit there is no line.
func (r *Report) Locate(root fs.FS) {
	places := map[string]Item{}
	for _, f := range r.Findings {
		for _, i := range f.Items {
			if i.Tool != "" && len(places) < 300 {
				places[i.Tool] = Item{}
			}
		}
	}
	if len(places) == 0 {
		return
	}
	files, left := 0, len(places)
	_ = fs.WalkDir(root, ".", func(path string, d fs.DirEntry, err error) error {
		name := d.Name()
		switch {
		case err != nil:
			return nil //nolint:nilerr // what cannot be read has no line
		case d.IsDir():
			if path != "." && (strings.HasPrefix(name, ".") || slices.Contains(skipped, name)) {
				return fs.SkipDir
			}
			return nil
		case left == 0, files >= 3000:
			return fs.SkipAll
		case !d.Type().IsRegular() || !slices.Contains(sources, filepath.Ext(name)) || strings.Contains(name, ".test.") || strings.Contains(name, "_test."):
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > 1<<20 {
			return nil
		}
		files++
		b, err := fs.ReadFile(root, path)
		if err != nil {
			return nil //nolint:nilerr // what cannot be read has no line
		}
		for tool, at := range places {
			if at.File != "" {
				continue
			}
			if n := position(b, tool); n >= 0 {
				places[tool] = Item{File: path, Line: 1 + bytes.Count(b[:n], []byte("\n"))}
				left--
			}
		}
		return nil
	})
	for n := range r.Findings {
		for m := range r.Findings[n].Items {
			i := &r.Findings[n].Items[m]
			if at := places[i.Tool]; at.File != "" {
				i.File, i.Line = at.File, at.Line
			}
		}
	}
}

func position(b []byte, tool string) int {
	first := -1
	for _, form := range []string{`"` + tool + `"`, `'` + tool + `'`, "`" + tool + "`", "def " + tool + "("} {
		if n := bytes.Index(b, []byte(form)); n >= 0 && (first < 0 || n < first) {
			first = n
		}
	}
	return first
}
