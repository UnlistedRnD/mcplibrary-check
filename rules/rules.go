// Package rules holds every check as data: what it asks, how much it counts for whom, where the rule is published and when it was read, and its English texts.
package rules

// Level says how much a check counts for a target.
type Level string

// The levels, from strongest to weakest. None means that the check does not count for the target.
const (
	Required Level = "required"
	Advice   Level = "advice"
	Look     Level = "look"
	None     Level = ""
)

// The groups of checks.
const (
	Connection = "connection"
	SignIn     = "sign_in"
	Tools      = "tools"
	Safety     = "safety"
	Package    = "package"
	Papers     = "papers"
)

// Source is a published page behind a rule and the day it was last read.
type Source struct {
	URL  string
	Read string
}

// Date is the day all rules were last compared with their sources.
const Date = "2026-12-23"

// The pages the rules come from.
var (
	ClaudeCriteria   = Source{"https://claude.com/docs/connectors/building/review-criteria", Date}
	ClaudeSubmission = Source{"https://claude.com/docs/connectors/building/submission", Date}
	ClaudeSignIn     = Source{"https://claude.com/docs/connectors/building/authentication", Date}
	ClaudeLater      = Source{"https://claude.com/docs/connectors/building/lazy-authentication", Date}
	ClaudePolicy     = Source{"https://support.claude.com/en/articles/13145358-anthropic-software-directory-policy", Date}
	ClaudeBuilding   = Source{"https://claude.com/docs/connectors/building/index", Date}
	ClaudeTesting    = Source{"https://claude.com/docs/connectors/building/testing", Date}
	ClaudeCode       = Source{"https://code.claude.com/docs/en/mcp", Date}

	OpenAIGuidelines = Source{"https://developers.openai.com/plugins/plugin-guidelines", Date}
	OpenAIReview     = Source{"https://developers.openai.com/plugins/deploy/app-review", Date}
	OpenAISubmission = Source{"https://developers.openai.com/plugins/deploy/submission", Date}
	OpenAISignIn     = Source{"https://developers.openai.com/plugins/build/auth", Date}
	OpenAIPackage    = Source{"https://developers.openai.com/plugins/build/plugins", Date}
	OpenAIInterface  = Source{"https://developers.openai.com/plugins/build/chatgpt-ui", Date}
	OpenAIDesktop    = Source{"https://developers.openai.com/plugins/deploy/desktop-only", Date}
	OpenAIReference  = Source{"https://developers.openai.com/plugins/reference", Date}

	SpecTransport  = Source{"https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http", Date}
	SpecVersioning = Source{"https://modelcontextprotocol.io/specification/2026-07-28/basic/versioning", Date}
	SpecTools      = Source{"https://modelcontextprotocol.io/specification/2026-07-28/server/tools", Date}
	SpecDiscovery  = Source{"https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/authorization-server-discovery", Date}
	SpecClients    = Source{"https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/client-registration", Date}
	SpecSignIn     = Source{"https://modelcontextprotocol.io/specification/2026-07-28/basic/authorization/index", Date}
	Registry       = Source{"https://github.com/modelcontextprotocol/registry/blob/main/docs/reference/server-json/generic-server-json.md", Date}
	Bundle         = Source{"https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md", Date}
	OSV            = Source{"https://google.github.io/osv.dev/post-v1-query/", Date}

	// Own marks a rule that is only our opinion.
	Own = Source{"https://www.mcplibrary.io/en/audit", Date}
)

// Rule describes one check. The first source is the main one.
type Rule struct {
	Code    string
	Group   string
	Claude  Level
	ChatGPT Level
	Quality Level
	Sources []Source
	// Passes says when the check passes.
	Passes string
	// Why says why it matters.
	Why string
	// Fix says what to change.
	Fix string
	// Example is a line to copy, empty if none helps.
	Example string
}

// All holds every rule in the order of the result page.
var All = concat(connection, signIn, tools, safety, packages, papers)

var byCode = index()

// Get returns the rule with the code.
func Get(code string) (Rule, bool) {
	r, ok := byCode[code]
	return r, ok
}

func concat(groups ...[]Rule) []Rule {
	var all []Rule
	for _, g := range groups {
		all = append(all, g...)
	}
	return all
}

func index() map[string]Rule {
	m := make(map[string]Rule, len(All))
	for _, r := range All {
		m[r.Code] = r
	}
	return m
}
