# Examples

Copy a file, change the marked lines, and commit it.

| File | Where it goes | What it does |
|---|---|---|
| [github.yml](github.yml) | `.github/workflows/mcp.yml` | Checks every pull request and writes one comment |
| [gitlab.yml](gitlab.yml) | `.gitlab-ci.yml` | Checks every merge request and shows the result as a test report |
| [settings.yaml](settings.yaml) | `mcplibrary.yaml` | Settings and own tests |

[server.py](server.py) is a small server with mistakes, to try the program in this folder: `npx mcplibrary check -- python3 server.py`.
