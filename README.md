# MCP Library Check

Tests your MCP server, so you find the problems before your users or a directory do. One command, no account.

**It's for you if you build an MCP server**, local or remote, in any language, and

- want to get into the directory of Claude or ChatGPT at the first try,
- have users who say "it doesn't connect", while it works for you,
- change your tools and want to see in the pull request whether that breaks something for your users.

It isn't a scanner for servers you don't trust. It really starts a local server on your computer, so only check what you would run anyway.

```
npx mcplibrary check https://mcp.example.com/mcp     # a remote server
npx mcplibrary check -- node dist/index.js           # a local server, started by you
npx mcplibrary check                                 # finds the server of this folder and asks before it starts anything
npx mcplibrary check npm:name                        # reads what is published (npm:, pypi: or a GitHub address), and starts nothing
```

To find the server of a folder, it looks at `server.json`, `manifest.json`, `.mcp.json` and `package.json`.

Here's a first run with the small [server.py](examples/server.py) from the folder [examples](examples). It takes half a second:

```
$ mcplibrary check -- python3 server.py
mcplibrary 1.0.0   Postgres Lens 2.1.0   2 tools   120 tokens

  Claude directory     2 to fix, 1 to look at
  ChatGPT directory    2 to fix, 1 to improve
  Quality              4 to improve, 1 to look at
  Tool list            120 of 10,000 tokens; heaviest: run_query 72, delete_table 48

  FIX  tool_title  The tool has no title.   claude
       run_query   server.py:5
       do   Add a short title to the tool.
       add  "title": "Run a read-only query"
       why  People see the title when the assistant asks for permission. Claude's directory requires it.

  FIX  read_or_destroy  The tool sets neither readOnlyHint nor destructiveHint to true or false.   claude, chatgpt
       run_query   server.py:5
       delete_table   server.py:7
       do   Set readOnlyHint to true for tools that only read. For all others set destructiveHint: true if they delete, overwrite or send something that cannot be taken back, false if they only add.
       add  "annotations": {"readOnlyHint": true}
       why  The assistant decides with these hints when it has to ask the user first.

  28 passed, 39 not tested. Details: mcplibrary check --verbose -- python3 server.py
exit code 1
```

(Real output, without three of the five findings.) Then `mcplibrary fix-list -- python3 server.py` writes the same as a task for a coding assistant, and `mcplibrary snapshot` keeps the tool list, so that the next check tells you what would break for your users.

It answers four questions:

1. **Can people connect?** With Claude, Claude Code, ChatGPT and Grok Build (formerly Cursor), not only with your own test client.
2. **Would the directories take this version?** Every rule names its published source and the day it was read.
3. **Did I break something** for people who already use the server?
4. **Will an assistant cope with it?** The size of the list and of the answers, and tools it can tell apart.

If something can't be measured, it says "not tested" and why. It never guesses.

**Why not just the MCP Inspector?** Use both. The [Inspector](https://github.com/modelcontextprotocol/inspector) is the official tool to look into a server and try it out. This program answers the four questions above, says what to change, and stops a build when something required is open.

## Install

| With | Command |
|---|---|
| Node | `npx mcplibrary`, or `npm install -g mcplibrary` |
| Python | `uvx mcplibrary`, or `pipx install mcplibrary` |
| Homebrew | `brew install unlistedrnd/tap/mcplibrary` |
| Go | `go install github.com/UnlistedRnD/mcplibrary-check/cmd/mcplibrary@latest` |
| Docker, for remote servers | `docker run --rm ghcr.io/unlistedrnd/mcplibrary-check check https://mcp.example.com/mcp` |
| By hand | An archive of the [releases](https://github.com/UnlistedRnD/mcplibrary-check/releases) |

It runs on Linux, Windows and macOS 13 or newer, on Intel and ARM. After an install, the command is `mcplibrary`.

Don't use `npx` inside a folder you don't trust, because npm reads the `.npmrc` there before this program runs. Install it globally with `npm install -g mcplibrary`, or start `npx` from another folder.

## Commands

| Command | What it does |
|---|---|
| `check` | Runs all checks |
| `connect <address>` | You sign in once in the browser. Then it tests what each assistant does: registration, sign-in page, token, renewal, two renewals at once, a dead token, a made-up token, a missing right |
| `fix-list` | The findings as a task for a coding assistant: file, line, wanted result, how to check it |
| `snapshot` | Writes `mcp-tools.json`. Commit it, and each pull request shows what changes for your users |
| `baseline` | Writes today's findings to `mcplibrary.baseline.json`. From then on only new ones count |
| `init` | Writes `mcplibrary.yaml` with proposals for your own tests, all switched off |

| Option | |
|---|---|
| `--against X` | Compares with a file, a git tag or branch, `npm:name@1.2.3`, `pypi:name@1.2.3`, or an address. A package is downloaded and started, in an empty folder of its own |
| `--format X` | `terminal`, `json`, `sarif`, `junit`, `markdown` |
| `--fail-on X` | What ends with exit code 1. `required` (default): what a directory or an assistant requires, breaking changes and your own tests. `breaking`: only the last two. `advice`: also advice. `never`: nothing |
| `--verbose` | Everything, also what was not tested |
| `--offline` | Asks nobody but the server itself |
| `--yes` | Starts the server that was found, and does what `mcplibrary.yaml` says, without asking |
| `--send` | Names the variables of the environment that may go to the server, such as `--send MCPLIBRARY_TOKEN,TEST_USER` |
| `--keep-login` | With `connect`: keeps the sign-in in the keychain of your computer, so that `check` can use it |
| `--new` | With `baseline`: takes new findings into an existing file |

If you want the breaking change, release a new main version, or accept it with `mcplibrary snapshot` and commit the file.

Exit codes: **0** nothing required is open, **1** something to fix, **2** the server could not be started, reached or tested in full, **3** wrong use. A server that asks for a sign-in is tested up to the sign-in page when there is no token, and that alone ends with 0. Name your logins in the settings, and a forgotten token ends with 2. They, the JSON format and the settings stay the same within a main version. New rules never fail a build before the next main version.

## On GitHub

```yaml
name: MCP
on: pull_request
permissions: { contents: read, pull-requests: write }
jobs:
  check:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v7
        with: { fetch-depth: 0 } # to compare with the main branch
      - uses: actions/setup-node@v7 # whatever your server needs to start
        with: { node-version: 24 }
      - run: npm ci
      - uses: UnlistedRnD/mcplibrary-check@v1 # better: the hash of a version
        with:
          run: npx tsx src/index.ts # the command that starts your server
```

It writes one comment in the pull request and changes it with each run. A pull request from a fork gets no secrets and sends nothing; its result is in the summary of the run. The comment and the summary hold no errors, output or answers of your server. They name only what it shows to everybody, such as its tools and the addresses of its sign-in. The rest is in the log and in the files, and in a public repository others can read the log as well. `pull_request_target` is refused.

Inputs: `run` or `url`, `directory`, `fail-on`, `send`, `token`. Outputs: the files `sarif` and `json`. For findings at the right line, hand `${{ steps.<id>.outputs.sarif }}` to `github/codeql-action/upload-sarif`.

**The job is not a wall around your server.** We start it without the tokens of the build, but it runs as the same user on the same machine, so hostile code in it or in one of its packages could still read them. Give the job of the check only the permissions above and no other secrets. Do not publish to npm or PyPI from the same workflow.

Elsewhere: run the same command, with `--format junit` for the report. Where nobody can be asked, `mcplibrary.yaml` needs `--yes` when it sets variables or has tests, and `--send NAMES` when tokens or variables go to a remote server. More to copy is in [examples](examples).

## Settings

All of it is optional, in `mcplibrary.yaml` (at most 256 KB, without YAML anchors):

```yaml
targets: [claude, chatgpt, quality] # what the result shows. Findings about safety are always shown
fail_on: required # or: breaking, advice, never
ignore:
  - check: read_or_destroy
    tool: reset_cache
    reason: deletes only our own cache # needed, and listed in each result
env: # for the local server, besides your own environment
  DATABASE_URL: ${TEST_DATABASE_URL}
logins: [reader, admin] # tokens from MCPLIBRARY_TOKEN_READER and MCPLIBRARY_TOKEN_ADMIN
tests:
  - call: run_query
    with: { sql: "select 1 as one" }
    expect: { contains: "one", under_ms: 2000, under_tokens: 10000 }
  - call: run_query
    login: reader
    with: { sql: "drop table users" }
    expect: { error: true, contains: "read-only" }
```

`${NAME}` comes from the environment and is blacked out in all output, except for values under 4 characters, and plain words and numbers whose name does not sound like a secret. A login without a token, or a token that the server refuses, ends with exit code 2. If it has tests of its own, they count as failed, and the exit code is 1. The folder may come from somebody else, so it never decides anything by itself. Before anything starts, the program shows in one question what `mcplibrary.yaml` wants: the variables that it sets with their values as written, each call with its values, and which variables of your environment would go to which address. That includes the tokens of `logins`, and any token or kept sign-in for an address that only a file of the folder names. Where nobody can be asked:

- `--yes` agrees to the variables that are set and to the calls. The action does that for you.
- `--send` (in the action `send`) names the variables that may go to a remote server, such as `MCPLIBRARY_TOKEN_READER`. `--yes` does not answer that. The action needs no `send` for the tokens of `logins` when the workflow names the address in `url`.

`MCPLIBRARY_` variables, and in a build on GitHub `GITHUB_TOKEN`, `GH_TOKEN` and those that begin with `ACTIONS_` or `INPUT_`, cannot be used as `${NAME}`.

## What it does and does not do

- **It never calls a tool**, unless your own test in `mcplibrary.yaml` says so.
- No telemetry, no account, no upload. Requests go to the server, its sign-in server and the pages it names, and with the name of your package to [OSV](https://osv.dev) for known holes. `--offline` leaves out everything but the server and its sign-in.
- For a remote server with a sign-in, `check` and `connect` try what comes before the sign-in page: the program registers a client named "MCP Library Check" at your server up to 5 times, once for each kind of redirect address, and takes it back where the server offers that. A server that reads client documents instead gets the published ones of the assistants, and `connect` signs in with the one of Claude Code.
- A sign-in stays in memory. `--keep-login` puts it into the keychain, never into a file.
- Texts of the server and of the folder are not trusted: control characters are removed, sizes are limited, and in Markdown they stand as code.
- It behaves like the assistants as far as they publish what they do. It is none of them.

## Limits

- A remote server must have a public address. `localhost` works, an address inside a private network (such as `10.0.0.5`) does not. `HTTP_PROXY` and `HTTPS_PROXY` are not used.
- A very large definition of a tool, such as one with thousands of choices that all changed, can be compared only in part. The result names the tool, and the exit code is 2.
- Every request names itself `MCPLibraryAudit/1.0`. A server whose `robots.txt` shuts out `MCPLibraryAudit` is not tested.
- `check npm:name`, `check pypi:name` and `check` with the address of a GitHub repository test what is published there. The package is downloaded and read, never started. If it names a remote server, that one is asked as well. For GitHub, a token in `GITHUB_TOKEN` is used if there is one; it goes to GitHub only.

## License

[Apache 2.0](LICENSE). The licenses of the libraries in the program are in the file `THIRD_PARTY_LICENSES` of each package.

Want to help? See [CONTRIBUTING](CONTRIBUTING.md). Found a security problem? See [SECURITY](SECURITY.md).

Made by [Unlisted R&D](https://www.unlistedrnd.com), the company behind [MCP Library](https://www.mcplibrary.io).
