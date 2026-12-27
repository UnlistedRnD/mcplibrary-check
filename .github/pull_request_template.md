**What changes, and for whom?**

**For a new or changed check**

- [ ] The source and the day it was read stand in the rule
- [ ] A server that passes and one that fails are tests
- [ ] The text says what to change

`go vet ./... && go test ./... && golangci-lint run` is green, and each commit is signed off (`git commit -s`).
