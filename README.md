# slopsquat-guard

[![CI](https://github.com/iamumarmushtaq/slopsquat-guard/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/slopsquat-guard/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/slopsquat-guard/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/slopsquat-guard) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Check that the packages an AI told you to install are real, before you install them.**

AI coding assistants sometimes recommend packages that don't exist. A 2024 study of 16 code models found that about 1 in 5 suggested packages were made up, and the same fake names came back again and again. Attackers register those names and fill them with malware. This is called slopsquatting.

Give this tool the AI's answer, your `requirements.txt`, `pyproject.toml` or `package.json`. It pulls out every package name and asks PyPI and npm:

- Does it exist at all?
- Was it first published only days ago?
- Does it have only one or two releases, or almost no downloads?
- Is the name one typo away from a famous package?

## Run

No install, no third-party packages. Python 3.10 or newer. The demo works offline:

```bash
python3 slopsquat_guard.py examples/ai-chat.md examples/project/requirements.txt examples/project/package.json --offline examples/registry-snapshot.json --now 2026-12-16
```

On your own project (this one asks PyPI and npm live):

```bash
python3 slopsquat_guard.py requirements.txt package.json
python3 slopsquat_guard.py chat.md                  # a saved AI answer, or any code file
pbpaste | python3 slopsquat_guard.py -              # read from the clipboard or a pipe
python3 slopsquat_guard.py --pip fastapi-auth-kit --npm react-pdf-easy
python3 slopsquat_guard.py requirements.txt --strict --json
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/slopsquat-guard` and run `slopsquat-guard`.

## Sample output

```console
$ python3 slopsquat_guard.py examples/ai-chat.md examples/project/requirements.txt examples/project/package.json --offline examples/registry-snapshot.json --now 2026-12-16
Checked 11 package(s): 4 high risk, 2 worth a look, 5 fine

[HIGH  ] npm react-tooltip-pro-max  (dependencies)
           doesn't exist on npm: an AI may have made it up, and anyone could register it
[HIGH  ] pip invoice-ocr-tools  (pip install)
           doesn't exist on PyPI: an AI may have made it up, and anyone could register it
[HIGH  ] pip reqeusts  (requirements)
           doesn't exist on PyPI: an AI may have made it up, and anyone could register it
           did you mean 'requests'?
[HIGH  ] pip slack-sdk-helpers  (pip install)
           first published only 6 day(s) ago
[CHECK ] npm expresss  (npm install)
           name is very close to the popular package 'express'; check you meant this one
[CHECK ] pip flask-login-secure-pro  (requirements)
           young (87 days) with only 1 release(s)
[OK    ] npm axios  (npm install)
[OK    ] npm express  (dependencies)
[OK    ] npm lodash  (dependencies)
[OK    ] pip pdfplumber  (pip install)
[OK    ] pip requests  (pip install)

Don't install the HIGH ones until you've checked them by hand.
```

## What it reads

| Input | What it pulls out |
|---|---|
| Any text or Markdown (an AI chat you saved) | `pip install`, `uv add`, `poetry add`, `npm i`, `yarn add`, `pnpm add`, `bun add` lines, plus Python and JavaScript imports |
| `requirements*.txt` | every package line |
| `pyproject.toml` | `dependencies`, optional dependencies, and Poetry dependencies |
| `package.json` | dependencies, devDependencies, optional and peer dependencies (skips `file:` and `git` ones) |

It skips Python's and Node's built-in modules, and knows common import names that differ from the package name (`cv2` is `opencv-python`, `PIL` is `pillow`, `sklearn` is `scikit-learn`, `yaml` is `pyyaml` and more).

## Use it in CI

```yaml
- run: python3 slopsquat_guard.py requirements.txt
```

The step fails if any package is high risk. Add `--strict` to also fail on "worth a look".

## Exit codes

- `0`: nothing high risk (with `--strict`: nothing worth a look either)
- `1`: a high-risk package, or a registry couldn't be reached
- `2`: a file doesn't exist

## Good to know

- It only reads public registry data. It never installs or runs anything.
- "Exists and looks established" doesn't prove a package is safe. It only means it isn't a made-up name.
- npm download counts come from api.npmjs.org. If that site can't be reached, the check still works without them.

## Tests

```bash
python3 -m unittest discover -s tests
```

## License

MIT. See [LICENSE](LICENSE).
