# Security

Found a security problem? Thank you for looking! Please tell us in private: open the Security tab of this repository and choose "Report a vulnerability". A short description and the steps to repeat it are all we need.

We read every report and usually answer within a few days. Fixes go into the newest version, so please check that you're on it first.

**We don't have a bug bounty program, and we don't pay for reports.** If you'd like, we'll name you in the release notes.

## What matters most

- A tested server that reaches the terminal, the files or the environment of the person who tests it
- A secret that shows up in any output
- A tool that is called although no test asks for it
- A pull request from a fork that gets secrets or sends something
- A token that goes to any host but its own

## What we know and can't fully prevent

- **A sign-in server can send you on to somebody else's sign-in page.** If that service doesn't say who it is in its answer (`iss`, RFC 9207), no client can notice, and the code goes to the server you're testing. That's why `connect` names the host of the page and the host that gets the code. If the page in your browser belongs to another service, close it.
- **A command that you agree to runs in the folder**, so files there, such as `.npmrc`, can change what it does.
- **`npx` reads the `.npmrc` of a folder before our program starts**, and that file can load code. In a folder you don't trust, install the program globally and run `mcplibrary`, or start `npx` from another folder.
- **For `--against` and git, we skip the entries of `PATH` that belong to the project**: the tested folder itself, relative entries, and `node_modules/.bin` in it or above it. Other folders below it, such as `.local/bin` in a home folder, are used if they're in your `PATH`. When npm starts the program, all `npm_config_` variables are left out too, even those you set yourself in small letters.
- **We find hidden text in its usual forms only.** Some tricks look just like ordinary text: a variation selector after Chinese, Japanese or Korean characters, joiners in scripts that use them, or a few direction marks in a long Arabic or Hebrew text. Encoded blocks can be missed when they're short or partly not text.

## Is this file really from us?

The workflow `release` of this repository builds and signs every file of a release on GitHub. Check one with:

```sh
gh attestation verify <file> --repo UnlistedRnD/mcplibrary-check
```

The packages on npm and PyPI and the container image carry the proof of their own registry.
