# Security

Found a security problem? Thank you for looking! Please tell us in private: open the Security tab of this repository and choose "Report a vulnerability". We answer within three working days, and we're happy to name you in the release if you like.

We support the newest version.

We care most about these: a tested server that reaches the terminal, the files or the environment of the person who tests it; a secret in any output; a tool that is called without an own test; a fork that gets secrets or sends something; a token that goes to another host than its own.

Known limits:

- `connect` tests a sign-in server that somebody else names. When that server sends its own sign-in page on to the page of an honest service, and the honest service does not say who it is in its answer (`iss`, RFC 9207), no client can notice it, and the code goes to the server that was tested. So `connect` names the host of the page and the host that receives the code. If the page in your browser belongs to another service, close it.
- A command that you agree to runs in the folder, so files there such as `.npmrc` can change what it does.
- `npx mcplibrary` in the folder of a stranger: npm reads the `.npmrc` of that folder before our program runs, and its `node-options` can load a file of the folder. Nothing in this program can prevent it. For a folder that you do not trust, install the program globally and run `mcplibrary`, or start `npx` from another folder.
- For `--against` and git, entries of `PATH` that belong to the project are not used: the tested folder itself, relative entries, and `node_modules/.bin` in it or above. Other folders below it, such as the `.local/bin` of a home folder, are used when they stand in your `PATH`. When npm started the program, its `npm_config_` variables are left out as well, also those that you set yourself in small letters.
- Hidden text is found by its usual forms. Words can still be hidden in ways that look like ordinary text, for example with a variation selector after signs of Chinese, Japanese or Korean, with joiners between letters of scripts that use them, or with a few direction marks in a long Arabic or Hebrew text (8, and one more for every 50 letters). An encoded block is not found when a third or more of its bytes are no text, or when it is short and a quarter are.

Every file of a release here on GitHub is built and signed by the workflow `release` of this repository. Check it with `gh attestation verify <file> --repo UnlistedRnD/mcplibrary-check`. The packages on npm and PyPI and the container image carry the proof of their own registry.
