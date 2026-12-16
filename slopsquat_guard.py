#!/usr/bin/env python3
"""slopsquat-guard: check that the packages an AI told you to install are real.

AI coding assistants sometimes recommend packages that don't exist. Attackers
watch for those made-up names, register them, and fill them with malware
("slopsquatting"). Before you run `pip install` or `npm install` on code an
AI wrote, this tool checks every package name against PyPI and npm:

  - does it exist at all?
  - was it first published only days ago?
  - does it have very few releases or downloads?
  - is its name one letter away from a famous package?

It reads requirements files, pyproject.toml, package.json, or any text such
as a chat transcript or a code file, and pulls the package names out.

Standard library only. Python 3.10+.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from typing import Callable

__version__ = "0.1.0"
UTC = timezone.utc
USER_AGENT = f"slopsquat-guard/{__version__} (+https://github.com/iamumarmushtaq/slopsquat-guard)"

HIGH, MEDIUM, OK = "high", "medium", "ok"
ORDER = {HIGH: 0, MEDIUM: 1, OK: 2}

POPULAR_PYPI = """
requests urllib3 boto3 botocore numpy pandas setuptools pip wheel six certifi idna charset-normalizer
python-dateutil pyyaml typing-extensions s3transfer packaging cryptography attrs pydantic jinja2 click
markupsafe pytz protobuf cffi pycparser jmespath rsa pyasn1 wrapt platformdirs filelock virtualenv
importlib-metadata zipp tomli pluggy pytest colorama grpcio scipy pillow matplotlib scikit-learn
sqlalchemy flask django fastapi uvicorn starlette httpx aiohttp anyio sniffio h11 websockets
beautifulsoup4 lxml openpyxl psutil tqdm rich docker redis pymongo psycopg2 psycopg2-binary
pyjwt oauthlib requests-oauthlib google-auth google-api-core googleapis-common-protos openai
anthropic tiktoken transformers torch tensorflow keras opencv-python langchain llama-index
huggingface-hub datasets tokenizers safetensors regex networkx sympy seaborn plotly dash streamlit
gradio boto selenium playwright scrapy paramiko fabric celery kombu gunicorn werkzeug marshmallow
alembic black flake8 isort mypy pylint ruff coverage tox nox poetry pre-commit pytest-cov mock
faker hypothesis arrow pendulum toml pyparsing decorator tabulate termcolor python-dotenv dotenv
xlrd xlsxwriter reportlab pypdf pymupdf markdown mkdocs sphinx docutils pygments nltk spacy gensim
statsmodels xgboost lightgbm catboost joblib numba dask pyarrow polars orjson ujson simplejson
""".split()

POPULAR_NPM = """
react react-dom next vue angular svelte express koa fastify axios lodash underscore moment dayjs
date-fns chalk commander yargs inquirer debug dotenv uuid nanoid ws socket.io jsonwebtoken bcrypt
bcryptjs cors body-parser cookie-parser helmet morgan mongoose sequelize prisma typeorm pg mysql
mysql2 redis ioredis webpack vite rollup esbuild babel-loader typescript ts-node eslint prettier
jest mocha chai vitest cypress playwright puppeteer tailwindcss postcss autoprefixer sass less
classnames clsx zod yup joi formik react-hook-form redux react-redux zustand mobx rxjs immer
react-router react-router-dom styled-components emotion framer-motion three d3 chart.js
node-fetch cross-fetch got superagent cheerio jsdom marked markdown-it highlight.js prismjs
nodemon concurrently rimraf glob minimist semver fs-extra mkdirp chokidar ora boxen figlet
colors kleur picocolors async bluebird q lru-cache node-cache sharp jimp multer formidable
nodemailer twilio stripe openai @anthropic-ai/sdk firebase aws-sdk @aws-sdk/client-s3 graphql
apollo-server @apollo/client electron react-native expo tslib core-js regenerator-runtime
""".split()

# Python import names that differ from the package name on PyPI.
IMPORT_TO_PYPI = {
    "cv2": "opencv-python", "PIL": "pillow", "sklearn": "scikit-learn", "yaml": "pyyaml",
    "bs4": "beautifulsoup4", "dateutil": "python-dateutil", "dotenv": "python-dotenv",
    "jwt": "pyjwt", "google": None, "attr": "attrs", "Crypto": "pycryptodome", "fitz": "pymupdf",
    "docx": "python-docx", "pptx": "python-pptx", "serial": "pyserial", "usb": "pyusb",
    "magic": "python-magic", "OpenSSL": "pyopenssl", "telegram": "python-telegram-bot",
    "discord": "discord.py", "github": "pygithub", "gi": None, "win32api": "pywin32",
    "win32com": "pywin32", "pkg_resources": "setuptools", "skimage": "scikit-image",
    "mpl_toolkits": None, "typing_extensions": "typing-extensions", "MySQLdb": "mysqlclient",
    "psycopg2": "psycopg2-binary", "zmq": "pyzmq", "Levenshtein": "python-levenshtein",
}
NODE_BUILTINS = set("""assert async_hooks buffer child_process cluster console constants crypto dgram
diagnostics_channel dns domain events fs fs/promises http http2 https inspector module net os path
path/posix path/win32 perf_hooks process punycode querystring readline repl stream stream/promises
string_decoder sys timers timers/promises tls trace_events tty url util util/types v8 vm wasi
worker_threads zlib test""".split())
STDLIB = set(getattr(sys, "stdlib_module_names", ())) | {"__future__"}

PIP_CMD = re.compile(r"(?:pip3?|python3? -m pip|uv pip|uv|poetry|pipx)\s+(?:install|add)\s+([^\n`;&|#]+)")
NPM_CMD = re.compile(r"(?:npm\s+(?:install|i|add)|yarn\s+add|pnpm\s+(?:add|install|i)|bun\s+add)\s+([^\n`;&|#]+)")
PY_IMPORT = re.compile(r"^\s*(?:from\s+([A-Za-z_][\w]*)[\w.]*\s+import|import\s+([A-Za-z_][\w]*))", re.M)
JS_IMPORT = re.compile(r"""(?:require\(\s*|import\s*\(\s*|from\s+|import\s+)['"]([^'"\s]+)['"]""")
REQ_LINE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")


# ------------------------------------------------------------ extraction
def _clean_pkg(token: str, eco: str) -> str | None:
    token = token.strip().strip("'\"")
    if not token or token.startswith("-") or "/" in token and eco == "pypi" or token.startswith((".", "git+", "http")):
        return None
    if eco == "pypi":
        m = REQ_LINE.match(token)
        return m.group(1).lower().replace("_", "-") if m else None
    # npm: strip version, keep scope
    if token.startswith("@"):
        parts = token.split("@")
        return "@" + parts[1] if len(parts) > 1 and parts[1] else None
    return token.split("@")[0] or None


def npm_root(spec: str) -> str | None:
    if spec.startswith(("node:", ".", "/", "~", "#")) or "://" in spec:
        return None
    parts = spec.split("/")
    name = "/".join(parts[:2]) if spec.startswith("@") else parts[0]
    return None if name in NODE_BUILTINS else name


def extract(text: str, filename: str = "") -> list[tuple[str, str, str]]:
    """Return (ecosystem, package, how_found) found in a file's text."""
    found: list[tuple[str, str, str]] = []
    base = os.path.basename(filename).lower()
    if base == "package.json":
        try:
            data = json.loads(text)
        except ValueError:
            data = {}
        for key in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            for name, ver in (data.get(key) or {}).items():
                if isinstance(ver, str) and ver.startswith(("file:", "link:", "workspace:", "git", "http")):
                    continue
                found.append(("npm", name, key))
        return _dedupe(found)
    if base.startswith("requirements") and base.endswith(".txt") or base.endswith(".in"):
        for line in text.splitlines():
            line = line.split("#", 1)[0].strip()
            if not line or line.startswith("-"):
                continue
            name = _clean_pkg(line, "pypi")
            if name:
                found.append(("pypi", name, "requirements"))
        return _dedupe(found)
    if base == "pyproject.toml":
        for m in re.finditer(r"""['"]([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(?:[<>=!~;].*?)?['"]""",
                             _toml_dep_sections(text)):
            found.append(("pypi", m.group(1).lower().replace("_", "-"), "pyproject"))
        return _dedupe(found)
    # Any other text: commands and imports.
    for m in PIP_CMD.finditer(text):
        for tok in m.group(1).split():
            name = _clean_pkg(tok, "pypi")
            if name and name not in ("install", "add"):
                found.append(("pypi", name, "pip install"))
    for m in NPM_CMD.finditer(text):
        for tok in m.group(1).split():
            name = _clean_pkg(tok, "npm")
            if name:
                found.append(("npm", name, "npm install"))
    if base.endswith((".py", ".md", ".txt", ".ipynb")) or not base:
        for m in PY_IMPORT.finditer(text):
            mod = m.group(1) or m.group(2)
            if mod in STDLIB:
                continue
            pkg = IMPORT_TO_PYPI.get(mod, mod.lower().replace("_", "-"))
            if pkg:
                found.append(("pypi", pkg, f"import {mod}"))
    if base.endswith((".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".md", ".txt", ".vue", ".svelte")) or not base:
        for m in JS_IMPORT.finditer(text):
            name = npm_root(m.group(1))
            if name:
                found.append(("npm", name, "import"))
    return _dedupe(found)


def _toml_dep_sections(text: str) -> str:
    """Only the dependency lists of a pyproject.toml, so we don't read names from other settings."""
    out = []
    m = re.search(r"^dependencies\s*=\s*\[", text, re.M)
    if m:
        out.append(_until_close(text, m.end()))
    sec = re.search(r"^\[project\.optional-dependencies\](.*?)(?=^\[|\Z)", text, re.M | re.S)
    if sec:
        out.append(sec.group(1))
    for name in re.finditer(r"^\[tool\.poetry\.(?:dev-)?dependencies\](.*?)(?=^\[|\Z)", text, re.M | re.S):
        out.extend(f'"{k}"' for k in re.findall(r"^([A-Za-z0-9][A-Za-z0-9._-]*)\s*=", name.group(1), re.M)
                   if k.lower() != "python")
    return "\n".join(out)


def _until_close(text: str, start: int) -> str:
    """Text from start up to the ] that closes the list, ignoring brackets inside quotes."""
    depth, quote = 1, None
    for i in range(start, len(text)):
        ch = text[i]
        if quote:
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch == "[":
            depth += 1
        elif ch == "]":
            depth -= 1
            if depth == 0:
                return text[start:i]
    return text[start:]


def _dedupe(items):
    seen, out = set(), []
    for eco, name, how in items:
        key = (eco, name.lower())
        if key not in seen:
            seen.add(key)
            out.append((eco, name, how))
    return out


# ------------------------------------------------------------ registry
def http_get_json(url: str, timeout: float = 15.0):
    req = urllib.request.Request(url, headers={"User-Agent": USER_AGENT, "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            return json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as exc:
        if exc.code == 404:
            return None
        raise


def lookup_pypi(name: str, get=http_get_json) -> dict | None:
    data = get(f"https://pypi.org/pypi/{urllib.parse.quote(name)}/json")
    if data is None:
        return None
    times = []
    for files in (data.get("releases") or {}).values():
        for f in files:
            t = f.get("upload_time_iso_8601") or f.get("upload_time")
            if t:
                times.append(t)
    first = min(times) if times else None
    return {"name": data.get("info", {}).get("name", name), "first_published": first,
            "releases": len(data.get("releases") or {}), "weekly_downloads": None,
            "summary": (data.get("info") or {}).get("summary") or ""}


def lookup_npm(name: str, get=http_get_json) -> dict | None:
    enc = urllib.parse.quote(name, safe="@")
    data = get(f"https://registry.npmjs.org/{enc.replace('/', '%2F')}")
    if data is None:
        return None
    created = (data.get("time") or {}).get("created")
    downloads = None
    try:
        dl = get(f"https://api.npmjs.org/downloads/point/last-week/{enc}")
        downloads = dl.get("downloads") if dl else None
    except (urllib.error.URLError, OSError, ValueError):
        pass
    return {"name": data.get("name", name), "first_published": created,
            "releases": len(data.get("versions") or {}), "weekly_downloads": downloads,
            "summary": data.get("description") or ""}


# ------------------------------------------------------------ judging
def edit_distance(a: str, b: str, limit: int = 3) -> int:
    """Typing-mistake distance: insert, delete, change, or swap two neighbouring letters."""
    if abs(len(a) - len(b)) > limit:
        return limit + 1
    d = [[0] * (len(b) + 1) for _ in range(len(a) + 1)]
    for i in range(len(a) + 1):
        d[i][0] = i
    for j in range(len(b) + 1):
        d[0][j] = j
    for i in range(1, len(a) + 1):
        for j in range(1, len(b) + 1):
            cost = a[i - 1] != b[j - 1]
            d[i][j] = min(d[i - 1][j] + 1, d[i][j - 1] + 1, d[i - 1][j - 1] + cost)
            if i > 1 and j > 1 and a[i - 1] == b[j - 2] and a[i - 2] == b[j - 1]:
                d[i][j] = min(d[i][j], d[i - 2][j - 2] + 1)
    return d[len(a)][len(b)]


def lookalike(name: str, eco: str) -> str | None:
    popular = POPULAR_PYPI if eco == "pypi" else POPULAR_NPM
    norm = name.lower()
    if norm in popular:
        return None
    for p in popular:
        if len(p) >= 4 and edit_distance(norm, p, 2) <= (1 if len(p) < 7 else 2):
            return p
        if norm.replace("-", "") == p.replace("-", "") and norm != p:
            return p
    return None


def judge(eco: str, name: str, info: dict | None, now: datetime, new_days: int = 30) -> dict:
    res = {"ecosystem": eco, "package": name, "verdict": OK, "reasons": [], "info": info}
    if info is None:
        res["verdict"] = HIGH
        res["reasons"].append("doesn't exist on " + ("PyPI" if eco == "pypi" else "npm")
                              + ": an AI may have made it up, and anyone could register it")
        sim = lookalike(name, eco)
        if sim:
            res["reasons"].append(f"did you mean '{sim}'?")
        return res
    sim = lookalike(name, eco)
    if sim:
        res["verdict"] = MEDIUM
        res["reasons"].append(f"name is very close to the popular package '{sim}'; check you meant this one")
    first = info.get("first_published")
    if first:
        age = (now - datetime.fromisoformat(first.replace("Z", "+00:00"))).days
        res["age_days"] = age
        if age < new_days:
            res["verdict"] = HIGH
            res["reasons"].append(f"first published only {age} day(s) ago")
        elif age < 180 and info.get("releases", 0) <= 2:
            res["verdict"] = _worst(res["verdict"], MEDIUM)
            res["reasons"].append(f"young ({age} days) with only {info.get('releases')} release(s)")
    dl = info.get("weekly_downloads")
    if dl is not None and dl < 50:
        res["verdict"] = _worst(res["verdict"], MEDIUM)
        res["reasons"].append(f"only {dl} downloads last week")
    if not res["reasons"]:
        res["reasons"].append("exists and looks established")
    return res


def _worst(a: str, b: str) -> str:
    return a if ORDER[a] <= ORDER[b] else b


def check(packages: list[tuple[str, str, str]], now: datetime | None = None,
          pypi: Callable = lookup_pypi, npm: Callable = lookup_npm) -> dict:
    now = now or datetime.now(UTC)
    results, errors = [], []
    for eco, name, how in packages:
        try:
            info = (pypi if eco == "pypi" else npm)(name)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            errors.append({"ecosystem": eco, "package": name, "error": str(exc)})
            continue
        r = judge(eco, name, info, now)
        r["found_by"] = how
        results.append(r)
    results.sort(key=lambda r: (ORDER[r["verdict"]], r["ecosystem"], r["package"]))
    counts = {k: sum(1 for r in results if r["verdict"] == k) for k in ORDER}
    return {"version": __version__, "checked_at": now.isoformat(), "results": results,
            "errors": errors, "counts": counts}


def load_offline(path: str):
    """Use a saved JSON file instead of the internet (for demos and tests)."""
    with open(path, encoding="utf-8") as fh:
        db = json.load(fh)
    return (lambda n: db.get("pypi", {}).get(n.lower())), (lambda n: db.get("npm", {}).get(n))


def render(rep: dict) -> str:
    c = rep["counts"]
    lines = [f"Checked {len(rep['results'])} package(s): {c[HIGH]} high risk, {c[MEDIUM]} worth a look, {c[OK]} fine", ""]
    label = {HIGH: "HIGH  ", MEDIUM: "CHECK ", OK: "OK    "}
    for r in rep["results"]:
        eco = "pip" if r["ecosystem"] == "pypi" else "npm"
        lines.append(f"[{label[r['verdict']]}] {eco} {r['package']}  ({r['found_by']})")
        if r["verdict"] != OK:
            for reason in r["reasons"]:
                lines.append(f"           {reason}")
    for e in rep["errors"]:
        lines.append(f"[ERROR ] {e['ecosystem']} {e['package']}: {e['error']}")
    if c[HIGH]:
        lines += ["", "Don't install the HIGH ones until you've checked them by hand."]
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="slopsquat-guard",
        description="Check that packages in AI-written code really exist and aren't suspicious, before you install them.")
    p.add_argument("files", nargs="*", help="requirements.txt, pyproject.toml, package.json, code, or a chat saved as text")
    p.add_argument("--pip", action="append", default=[], metavar="NAME", help="check one PyPI package (repeatable)")
    p.add_argument("--npm", action="append", default=[], metavar="NAME", help="check one npm package (repeatable)")
    p.add_argument("--offline", metavar="FILE", help="answer from a saved JSON file instead of the internet")
    p.add_argument("--now", help="pretend today is this date (YYYY-MM-DD)")
    p.add_argument("--strict", action="store_true", help="exit 1 on 'worth a look' too, not only high risk")
    p.add_argument("--json", action="store_true", help="print JSON")
    p.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    a = p.parse_args(argv)
    pkgs: list[tuple[str, str, str]] = []
    for f in a.files:
        if f == "-":
            pkgs += extract(sys.stdin.read())
            continue
        if not os.path.isfile(f):
            print(f"error: {f} is not a file", file=sys.stderr)
            return 2
        with open(f, encoding="utf-8", errors="replace") as fh:
            pkgs += extract(fh.read(), f)
    pkgs += [("pypi", n.lower(), "--pip") for n in a.pip] + [("npm", n, "--npm") for n in a.npm]
    pkgs = _dedupe(pkgs)
    if not pkgs:
        print("No package names found.")
        return 0
    now = datetime.fromisoformat(a.now).replace(tzinfo=UTC) if a.now else None
    kwargs = {}
    if a.offline:
        kwargs["pypi"], kwargs["npm"] = load_offline(a.offline)
    rep = check(pkgs, now, **kwargs)
    print(json.dumps(rep, indent=2) if a.json else render(rep))
    bad = rep["counts"][HIGH] + (rep["counts"][MEDIUM] if a.strict else 0) + len(rep["errors"])
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main())
