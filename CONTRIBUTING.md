# Contributing

A false alarm is worse than a missing check, because people take the program out of their build after the second one.

**A new rule needs**

- a published source, and the day you read it. `required` only if the page of a directory says so; everything else is `advice` or `look`
- one server that passes and one that fails, as a test
- a text that says what to change, not only what is wrong

New rules begin as advice and are raised in the next main version.

**A new or changed assistant** is a small file in `connect/profiles/` with the source and the day.

**Before you open a pull request**: `go vet ./... && go test ./... && golangci-lint run`. Tests start their own servers. They never talk to somebody else's.

Sign off each commit (`git commit -s`). With that you state the [Developer Certificate of Origin](https://developercertificate.org). There is no other agreement.

The website [mcplibrary.io](https://www.mcplibrary.io/en/audit) runs the same checks from this code. That is what comments mean by "the website".

Where things are: the folder itself holds the checks as pure functions, `rules/` their texts and sources, `collect/` talks to servers, `connect/` plays the sign-in, `compare/` finds what changed, `run/` makes the calls of your own tests, `report/` writes the result, `cmd/mcplibrary/` is the command, `release/` builds the packages.

A release: raise `VERSION` in `action.yml`, tag it `vX.Y.Z`, and start the workflow `release` on the tag. It publishes everything and updates the formula for Homebrew.
