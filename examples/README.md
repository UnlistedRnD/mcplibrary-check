# Examples

Copy a file, change the marked lines, and commit it. The three for GitHub and GitLab work from version 1.0.0 on.

| File | Where it goes | What it does |
|---|---|---|
| [github.yml](github.yml) | `.github/workflows/mcp.yml` | Checks every pull request and writes one comment |
| [github-publish.yml](github-publish.yml) | `.github/workflows/mcp-release.yml` | Sends the tool list of a release to your listing on mcplibrary.io |
| [gitlab.yml](gitlab.yml) | `.gitlab-ci.yml` | Checks every merge request and shows the result as a test report |
| [settings.yaml](settings.yaml) | `mcplibrary.yaml` | Settings and own tests |

[server.py](server.py) is a small server with mistakes, to try the program: `mcplibrary check -- python3 server.py`.
