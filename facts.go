package check

import (
	"encoding/json"
	"time"
)

// Facts is everything that was observed about a server. The checks read nothing else.
// A reason code says why something is missing; it is empty when the thing was looked at.
// Nothing in it is cleaned: addresses, headers, texts and files are as received and may hold keys. Never show, log or store it as it is.
type Facts struct {
	// Now is the time of the audit.
	Now time.Time
	// Endpoint is the address of the remote server, empty for a local one.
	Endpoint string
	Server   Server
	Auth     Auth

	Tools []Tool
	// ToolsReason says why the tool list is not known.
	ToolsReason string
	// MoreTools says that reading stopped before the end of the list.
	MoreTools bool
	// UI holds the interfaces the tools name, as far as they were read.
	UI []UIResource

	// Prompts and Start are only looked at by the command, not by the website.
	Prompts []Prompt
	Start   Start
	// TokenRefused says that the server did not accept the sign-in we were given.
	TokenRefused bool

	Package Package
	Repo    Repo
	// Files are the project files that were found, in the repository or in the package.
	Files Files

	Listing Listing
	Privacy Page
	Docs    Page
	Icon    Icon
}

// Server is what the endpoint showed without a sign-in.
type Server struct {
	// Reason says why nothing could be measured.
	Reason string
	// Private says that the name leads to an address inside a private network.
	Private bool
	// CertificateError is the reason the certificate was refused.
	CertificateError string
	// Secure says that a TLS connection with a valid certificate was made.
	Secure bool
	// Status is the HTTP status of the last answer while connecting.
	Status int
	// Speaks says that the handshake worked, Listed that the tools were listed.
	Speaks bool
	// Failed says that the handshake got an error of the protocol, such as a database that is not there.
	Failed bool
	Listed bool
	// Closed says that the server asked for a sign-in before it listed its tools, PromptsClosed that it did so for its prompts alone.
	Closed, PromptsClosed bool
	// ListReason says why the tool list could not be read to its end, although that is no fault of the server.
	ListReason string
	// Problem is what went wrong while speaking MCP, as plain text.
	Problem string
	// OldTransport says that only the deprecated HTTP+SSE transport answered.
	OldTransport bool
	// Versions are the protocol versions the server named.
	Versions []string
	// Firewall names what answered instead of the server.
	Firewall string
	// Wrong is what official clients refuse in the handshake or the tool list, although we could read it.
	Wrong string
	// Undeclared says that the server lists tools, but does not name the capability tools.
	Undeclared bool
	// Took is the time for connecting and listing the tools.
	Took time.Duration

	Name         string
	Title        string
	Version      string
	Description  string
	Instructions string
	Website      string
	Icons        []string

	Origin        Probe
	OtherClient   Probe
	UnknownMethod Probe
}

// Prompt is one entry of the prompt list.
type Prompt struct {
	Name      string `json:"name"`
	Arguments []struct {
		Name     string `json:"name"`
		Required bool   `json:"required"`
	} `json:"arguments,omitempty"`
}

// Start is what a local server showed while it was started and stopped.
type Start struct {
	// Done says that a server was started.
	Done bool
	// Took is the time until its first answer.
	Took time.Duration
	// Noise is what came on standard output without being a message, Lines how many such lines there were.
	Noise []string
	Lines int
	// Stopped says that it ended by itself when its input was closed, Ended that it was gone before that.
	Stopped, Ended bool
}

// Probe is the result of one extra request.
type Probe struct {
	Done bool
	OK   bool
	Seen string
}

// Auth is what the server publishes about its sign-in. Nothing was signed in or registered.
type Auth struct {
	// Asked says that the server refused a request without a sign-in.
	Asked bool
	// Status and Header are those of the refusal.
	Status int
	Header string
	// Pointer is the address of the metadata from the header.
	Pointer string
	// HeaderScopes says that the header names scopes.
	HeaderScopes bool
	// Resource is the protected resource metadata, Issuer the metadata of the first authorization server.
	Resource Document
	Issuer   Document
	// OtherIssuer says that a later authorization server of the list publishes valid metadata, although the first one does not.
	OtherIssuer bool
	// Slowest is the longest time one of the documents took, TooSlow the address that did not answer in time.
	Slowest time.Duration
	TooSlow string
}

// Published says that there is metadata about a sign-in.
func (a Auth) Published() bool { return a.Resource.Found() }

// Document is a metadata document and how it was reached.
type Document struct {
	URL string
	// Reason says why it was not read although it should be there.
	Reason string
	// Problem names what is wrong with the document itself: metadata_missing, metadata_not_json or metadata_certificate.
	Problem string
	Fields  map[string]json.RawMessage
}

// Found says that a JSON object was read.
func (d Document) Found() bool { return d.Fields != nil }

// Text returns a field that is a string, otherwise an empty string.
func (d Document) Text(name string) string {
	var s string
	if Unmarshal(d.Fields[name], &s) != nil {
		return ""
	}
	return s
}

// List returns a field that is a list of strings, otherwise nil.
func (d Document) List(name string) []string {
	var l []string
	if Unmarshal(d.Fields[name], &l) != nil {
		return nil
	}
	return l
}

// True says that a field is the value true.
func (d Document) True(name string) bool {
	var b bool
	return Unmarshal(d.Fields[name], &b) == nil && b
}

// UIResource is an interface that a tool shows.
type UIResource struct {
	URI string
	// Reason says why it was not read.
	Reason string
	HasCSP bool
}

// Package is the published npm or PyPI package.
type Package struct {
	// Reason says why nothing was measured.
	Reason   string
	Registry string
	Name     string
	Version  string
	Found    bool

	Repository string
	// Folder is where the package lies in its repository, if it says so.
	Folder   string
	Licence  string
	Homepage string
	Support  string
	Released time.Time
	// InstallScripts are the commands that run on installation.
	InstallScripts []string
	// SourceOnly says that a Python package has no wheel and is built on installation.
	SourceOnly bool

	HolesReason string
	Holes       []Hole
}

// Hole is a published vulnerability.
type Hole struct {
	ID      string
	Summary string
}

// Repo is the public repository.
type Repo struct {
	Reason   string
	URL      string
	Found    bool
	Archived bool
	Licence  string
	Pushed   time.Time
}

// Files are project files that were read, never run.
type Files struct {
	// Reason says why no files were read.
	Reason     string
	ServerJSON []byte
	Manifest   []byte
	Readme     string
	// Names are the package names that the repository mentions in its own files.
	Names []string
	// BundleReason says why the content of the package was not read.
	BundleReason string
	Secrets      []Secret
}

// Secret is a key that was left in a file. Its value is never kept.
type Secret struct {
	File string
	Kind string
}

// Listing holds the texts and addresses of the maker.
type Listing struct {
	Name          string
	Website       string
	Privacy       string
	Documentation string
	Support       string
	Icon          string
}

// Page is a web page of the maker.
type Page struct {
	URL    string
	Reason string
	Status int
	// Text is the visible text, Language the language the page names.
	Text     string
	Language string
}

// Icon is what is known about the icon.
type Icon struct {
	URL string
	// OfServer says that the server names it and the maker gave none.
	OfServer bool
	Reason   string
	Status   int
	Bytes    int
	TooBig   bool
	Format   string
	Width    float64
	Height   float64
	// Units says that an SVG gives its size only as text with px.
	Units bool
}
