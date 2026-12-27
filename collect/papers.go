package collect

import (
	"bytes"
	"cmp"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"image"
	_ "image/jpeg" // icons may be JPEG
	_ "image/png"  // icons may be PNG
	"mime"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"unicode/utf8"

	_ "golang.org/x/image/webp" // icons may be WebP
	"golang.org/x/net/html"
	"golang.org/x/net/html/atom"

	check "github.com/UnlistedRnD/mcplibrary-check"
)

// papers opens the pages and the icon of the maker. Addresses that were not given come from the server, the manifest and the package.
func (a *audit) papers(ctx context.Context) {
	f := &a.facts
	l := &f.Listing
	var m struct {
		Name     string   `json:"display_name"`
		Docs     string   `json:"documentation"`
		Support  string   `json:"support"`
		Homepage string   `json:"homepage"`
		Icon     string   `json:"icon"`
		Policies []string `json:"privacy_policies"`
	}
	_ = check.Unmarshal(f.Files.Manifest, &m)
	var s struct {
		Title   string `json:"title"`
		Website string `json:"websiteUrl"`
	}
	_ = check.Unmarshal(small(f.Files.ServerJSON), &s)
	if len(m.Policies) > 0 {
		l.Privacy = cmp.Or(l.Privacy, m.Policies[0])
	}
	readme := ""
	if f.Files.Readme != "" {
		readme = f.Repo.URL
	}
	if !strings.HasPrefix(m.Icon, "https://") {
		m.Icon = ""
	}
	l.Name = cmp.Or(l.Name, f.Server.Title, s.Title, m.Name)
	l.Website = cmp.Or(l.Website, f.Server.Website, s.Website, m.Homepage, f.Package.Homepage)
	l.Documentation = cmp.Or(l.Documentation, m.Docs, readme)
	l.Support = cmp.Or(l.Support, m.Support, f.Package.Support)

	f.Privacy = a.page(ctx, l.Privacy)
	if l.Documentation != "" && l.Documentation == readme {
		f.Docs = check.Page{URL: readme, Status: http.StatusOK, Text: f.Files.Readme}
	} else {
		f.Docs = a.page(ctx, l.Documentation)
	}
	if l.Icon == "" && len(f.Server.Icons) > 0 {
		f.Icon = a.serverIcon(ctx, f.Server.Icons)
		l.Icon = f.Icon.URL
		return
	}
	l.Icon = cmp.Or(l.Icon, m.Icon)
	f.Icon = a.icon(ctx, l.Icon)
}

const maxIcons = 3

// serverIcon returns the first of the icons that suits, because a server may offer several sizes and formats, or else the first one.
func (a *audit) serverIcon(ctx context.Context, addresses []string) check.Icon {
	var first check.Icon
	for n, address := range addresses[:min(len(addresses), maxIcons)] {
		i := a.icon(ctx, address)
		i.OfServer = true
		if i.Fits() {
			return i
		}
		if n == 0 {
			first = i
		}
	}
	return first
}

func (a *audit) page(ctx context.Context, address string) check.Page {
	p := check.Page{URL: address}
	if address == "" {
		return p
	}
	if a.opts.Offline {
		p.Reason = "offline"
		return p
	}
	r, err := a.c.get(ctx, address)
	if err != nil {
		p.Reason = reason(ctx, err)
		return p
	}
	p.Status = r.status
	kind, _, _ := mime.ParseMediaType(r.header.Get("Content-Type"))
	switch kind {
	case "text/html", "application/xhtml+xml":
		if p.Text, p.Language, err = visibleText(r.body); err != nil {
			p.Text, p.Reason = "", reason(ctx, err)
		}
	case "text/plain", "text/markdown":
		if utf8.Valid(r.body) {
			p.Text = string(r.body)
		}
	}
	return p
}

// visibleText returns the text of a web page without its menus, one line for each block, with - before list items and one # for each level before headings, and the language it names.
// It ends with ErrTooLarge at a tag, script or style that is too large, because the text would lack what comes after it.
func visibleText(page []byte) (text, language string, err error) {
	var b strings.Builder
	skip, inside := atom.Atom(0), 0
	z := html.NewTokenizer(bytes.NewReader(page))
	z.SetMaxBuf(1 << 20) // one tag can have millions of attributes, which need far more memory than text
	for {
		kind := z.Next()
		if kind == html.ErrorToken {
			if errors.Is(z.Err(), html.ErrBufferExceeded) {
				err = ErrTooLarge
			}
			return b.String(), language, err
		}
		t := z.Token()
		switch {
		case skip != 0:
			if t.DataAtom == skip && kind == html.StartTagToken {
				inside++
			} else if t.DataAtom == skip && kind == html.EndTagToken {
				if inside--; inside == 0 {
					skip = 0
				}
			}
		case kind == html.TextToken:
			b.WriteString(strings.Join(strings.Fields(t.Data), " "))
			b.WriteByte(' ')
		case kind == html.StartTagToken || kind == html.EndTagToken || kind == html.SelfClosingTagToken:
			start := kind == html.StartTagToken
			switch t.DataAtom {
			case atom.Script, atom.Style, atom.Noscript, atom.Template, atom.Nav:
				if start {
					skip, inside = t.DataAtom, 1
				}
			case atom.Html:
				for _, attribute := range t.Attr {
					if attribute.Key == "lang" && len(attribute.Val) <= 100 {
						language = attribute.Val
					}
				}
			case atom.Li:
				b.WriteString(map[bool]string{true: "\n- "}[start])
			case atom.H1, atom.H2, atom.H3, atom.H4:
				b.WriteString("\n")
				if start {
					b.WriteString(strings.Repeat("#", int(t.Data[1]-'0')) + " ")
				}
			case atom.P, atom.Div, atom.Br, atom.Tr, atom.Section, atom.Ul, atom.Ol, atom.Blockquote, atom.Pre:
				b.WriteByte('\n')
			}
		}
	}
}

func (a *audit) icon(ctx context.Context, address string) check.Icon {
	i := check.Icon{URL: check.Plain(address, 200)}
	if address == "" {
		return i
	}
	var data []byte
	if rest, ok := strings.CutPrefix(address, "data:"); ok {
		data, i.Status = dataURL(rest), http.StatusOK
	} else if a.opts.Offline {
		i.Reason = "offline"
		return i
	} else {
		r, err := a.c.get(ctx, address)
		why := ""
		if err != nil {
			why = reason(ctx, err)
		}
		if why != "" && why != "too_large" {
			i.Reason = why
			return i
		}
		data, i.Status, i.TooBig = r.body, r.status, why != ""
	}
	i.Bytes = len(data)
	i.Format, i.Width, i.Height, i.Units = picture(data)
	return i
}

func dataURL(s string) []byte {
	kind, data, _ := strings.Cut(s, ",")
	if strings.HasSuffix(kind, ";base64") {
		raw, _ := base64.StdEncoding.DecodeString(data)
		return raw
	}
	text, _ := url.PathUnescape(data)
	return []byte(text)
}

// picture reads the format and the size from the head of an image, without decoding the picture itself.
func picture(data []byte) (format string, width, height float64, units bool) {
	if c, format, err := image.DecodeConfig(bytes.NewReader(data)); err == nil {
		return format, float64(c.Width), float64(c.Height), false
	}
	const head = 64 << 10 // the first tag can have millions of attributes, which need far more memory than text
	x := xml.NewDecoder(bytes.NewReader(data[:min(len(data), head)]))
	x.Strict = false
	for range 100 {
		token, err := x.RawToken()
		if err != nil {
			break
		}
		if start, ok := token.(xml.StartElement); ok {
			if start.Name.Local != "svg" {
				break
			}
			return svgSize(start.Attr)
		}
	}
	return "", 0, 0, false
}

// svgSize takes a square viewBox that is large enough before width and height, because either of them is enough for OpenAI.
// units says that only width or height with px give the size, where OpenAI asks for plain numbers.
func svgSize(attributes []xml.Attr) (format string, width, height float64, units bool) {
	var box []string
	for _, a := range attributes {
		value := strings.TrimSpace(a.Value)
		number, _ := strconv.ParseFloat(strings.TrimSuffix(value, "px"), 64)
		switch a.Name.Local {
		case "width":
			width = number
			units = units || strings.HasSuffix(value, "px")
		case "height":
			height = number
			units = units || strings.HasSuffix(value, "px")
		case "viewBox":
			box = strings.FieldsFunc(a.Value, func(r rune) bool { return r == ' ' || r == ',' })
		}
	}
	var boxWidth, boxHeight float64
	if len(box) == 4 {
		boxWidth, _ = strconv.ParseFloat(box[2], 64)
		boxHeight, _ = strconv.ParseFloat(box[3], 64)
	}
	switch {
	case boxWidth >= 48 && boxWidth == boxHeight:
		return "svg", boxWidth, boxHeight, false
	case width > 0 && height > 0:
		return "svg", width, height, units
	case boxWidth > 0 && boxHeight > 0:
		return "svg", boxWidth, boxHeight, false
	}
	return "", 0, 0, false
}
