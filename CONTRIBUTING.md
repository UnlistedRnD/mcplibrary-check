# Contributing

Thanks for stopping by! Bug reports, ideas and pull requests are all welcome, and small ones count too. If you're not sure about something, open an issue and ask. You don't need finished code to start a conversation.

Found a security problem? Please don't open an issue for it. [SECURITY](SECURITY.md) says how to tell us in private.

## Good ways to help

- **You got a false alarm.** Please tell us. These reports help the most, because a tool that is wrong once is hard to trust the next time.
- **We missed a problem.** If a directory refused your server, or it broke for your users and we said nothing, we'd love to add a check for it.
- **Something is hard to understand.** Clearer words are a real improvement, and an easy first pull request.

## Set up

You need Go:

```sh
git clone https://github.com/UnlistedRnD/mcplibrary-check
cd mcplibrary-check
go test ./...
```

The tests start their own small servers, so you can run them offline and as often as you like.

## Add or change a check

Three things make a check easy to accept:

1. **A source.** Link the page that asks for it and note the day you read it. If a directory requires it, the check is `required`. Everything else is `advice` or `look`.
2. **Two examples.** One server that passes and one that fails, as a test.
3. **A helpful text.** Say what to change, so people can fix it right away.

New checks start as advice. That gives everybody time to get used to them, and we can raise them in the next main version.

Is an assistant missing or out of date? Each one is a small file in `connect/profiles/`, with its source and the day.

## Open a pull request

Run this first, and you'll see the same result as we do. The last part needs [golangci-lint](https://golangci-lint.run/docs/welcome/install/):

```sh
go vet ./... && go test ./... && golangci-lint run
```

Please sign off your commits with `git commit -s`. It says that you wrote the change and may share it ([Developer Certificate of Origin](https://developercertificate.org)). There's nothing else to sign.

## Find your way around

| Folder | What's in it |
|---|---|
| the main folder | The checks, as plain functions |
| `rules/` | Their texts and sources |
| `collect/` | Talks to servers |
| `connect/` | Plays the sign-in |
| `compare/` | Finds what changed between two versions |
| `run/` | Runs the calls of your own tests |
| `report/` | Writes the result |
| `cmd/mcplibrary/` | The command |
| `release/` | Builds the packages |

[mcplibrary.io](https://www.mcplibrary.io) runs the same checks from this code. That's what comments mean by "the website".

## Release a version

For maintainers: set the new number as `VERSION` in `action.yml`, then push the tag `vX.Y.Z`. The rest happens by itself: GitHub, npm, PyPI, the container image and Homebrew. When all of it is online, move the tag `v1`, which people use in their workflows.
