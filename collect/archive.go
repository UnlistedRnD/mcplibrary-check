package collect

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"errors"
	"io"
	"path"
	"strings"
	"unicode/utf8"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

const (
	maxEntries  = 10_000
	maxFile     = 1 << 20
	maxUnpacked = 50 << 20
)

var errArchive = errors.New("the package could not be opened")

// ReadArchive looks for keys in all text files of a zip or a gzipped tar and returns the manifest of a bundle. Nothing is written to disk or run.
// Sizes are measured while reading, because the numbers in the archive may be wrong.
func ReadArchive(data []byte) (manifest []byte, secrets []check.Secret, err error) {
	left := int64(maxUnpacked)
	visit := func(name string, r io.Reader) error {
		content, err := io.ReadAll(io.LimitReader(r, min(maxFile+1, left+1)))
		left -= int64(len(content))
		switch {
		case err != nil:
			return errArchive
		case left < 0:
			return ErrTooLarge
		case len(content) > maxFile || !utf8.Valid(content):
			return nil
		}
		if name == "manifest.json" {
			manifest = content
		}
		if kind := check.FindSecret(string(content)); kind != "" && len(secrets) < 20 {
			secrets = append(secrets, check.Secret{File: name, Kind: kind})
		}
		return nil
	}
	if bytes.HasPrefix(data, []byte("PK")) {
		err = eachZip(data, visit)
	} else {
		err = eachTar(data, visit)
	}
	return manifest, secrets, err
}

func eachZip(data []byte, visit func(string, io.Reader) error) error {
	z, err := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	if err != nil {
		return errArchive
	}
	if len(z.File) > maxEntries {
		return ErrTooLarge
	}
	for _, f := range z.File {
		if f.FileInfo().IsDir() {
			continue
		}
		r, err := f.Open()
		if err != nil {
			return errArchive
		}
		err = visit(path.Clean(f.Name), r)
		_ = r.Close()
		if err != nil {
			return err
		}
	}
	return nil
}

// eachTar limits the whole stream too, because skipping a large file still unpacks it.
// The first folder is cut off: npm calls it package, PyPI puts the name and the version there.
func eachTar(data []byte, visit func(string, io.Reader) error) error {
	g, err := gzip.NewReader(bytes.NewReader(data))
	if err != nil {
		return errArchive
	}
	t := tar.NewReader(io.LimitReader(g, 2*maxUnpacked))
	for range maxEntries {
		h, err := t.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return errArchive
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		_, name, found := strings.Cut(path.Clean(h.Name), "/")
		if !found {
			name = h.Name
		}
		if err := visit(name, t); err != nil {
			return err
		}
	}
	return ErrTooLarge
}
