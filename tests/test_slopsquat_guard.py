import io
import json
import os
import sys
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timezone

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
sys.path.insert(0, ROOT)

import slopsquat_guard as sg  # noqa: E402

NOW = datetime(2026, 12, 16, tzinfo=timezone.utc)
SNAP = os.path.join(ROOT, "examples", "registry-snapshot.json")


def info(first="2015-01-01T00:00:00Z", releases=50, downloads=None):
    return {"name": "x", "first_published": first, "releases": releases, "weekly_downloads": downloads}


class ExtractTests(unittest.TestCase):
    def names(self, text, fn=""):
        return [(e, n) for e, n, _ in sg.extract(text, fn)]

    def test_pip_install_line(self):
        got = self.names("pip install requests flask==3.0 'rich>=13' -U --quiet")
        self.assertEqual(got, [("pypi", "requests"), ("pypi", "flask"), ("pypi", "rich")])

    def test_python_m_pip_and_uv(self):
        got = self.names("python3 -m pip install numpy\nuv add polars")
        self.assertIn(("pypi", "numpy"), got)
        self.assertIn(("pypi", "polars"), got)

    def test_npm_yarn_pnpm(self):
        got = self.names("npm i axios@1.7.0\nyarn add @scope/pkg@^2\npnpm add zod")
        self.assertEqual(got, [("npm", "axios"), ("npm", "@scope/pkg"), ("npm", "zod")])

    def test_python_imports_skip_stdlib_and_map_names(self):
        got = self.names("import os\nimport json\nimport cv2\nfrom PIL import Image\nimport yaml\n", "x.py")
        self.assertEqual(got, [("pypi", "opencv-python"), ("pypi", "pillow"), ("pypi", "pyyaml")])

    def test_js_imports_skip_builtins_and_relative(self):
        text = "import fs from 'fs'\nimport x from './x'\nconst a = require('node:path')\nimport y from '@org/lib/sub'\nconst z = require('chalk')"
        self.assertEqual(self.names(text, "a.js"), [("npm", "@org/lib"), ("npm", "chalk")])

    def test_requirements_file(self):
        text = "# comment\nrequests==2.0\n-r other.txt\nDjango_Rest>=1 ; python_version>'3'\n\n"
        self.assertEqual(self.names(text, "requirements.txt"), [("pypi", "requests"), ("pypi", "django-rest")])

    def test_package_json_skips_local_deps(self):
        data = json.dumps({"dependencies": {"a": "^1"}, "devDependencies": {"b": "1", "c": "file:../c"}})
        self.assertEqual(self.names(data, "package.json"), [("npm", "a"), ("npm", "b")])

    def test_pyproject(self):
        text = '[project]\nname = "me"\ndependencies = [\n  "httpx>=0.27",\n  "rich[jupyter]",\n]\n[tool.ruff]\nselect = ["E"]\n'
        self.assertEqual(self.names(text, "pyproject.toml"), [("pypi", "httpx"), ("pypi", "rich")])

    def test_poetry(self):
        text = '[tool.poetry.dependencies]\npython = "^3.11"\nfastapi = "^0.110"\n'
        self.assertEqual(self.names(text, "pyproject.toml"), [("pypi", "fastapi")])

    def test_dedupe(self):
        got = self.names("pip install requests\nimport requests\n", "notes.md")
        self.assertEqual(got, [("pypi", "requests")])


class JudgeTests(unittest.TestCase):
    def test_missing_is_high_with_hint(self):
        r = sg.judge("pypi", "reqeusts", None, NOW)
        self.assertEqual(r["verdict"], sg.HIGH)
        self.assertTrue(any("requests" in x for x in r["reasons"]))

    def test_brand_new_is_high(self):
        r = sg.judge("pypi", "shiny", info(first="2026-12-10T00:00:00Z", releases=1), NOW)
        self.assertEqual(r["verdict"], sg.HIGH)
        self.assertEqual(r["age_days"], 6)

    def test_young_few_releases_is_medium(self):
        r = sg.judge("pypi", "shiny", info(first="2026-08-01T00:00:00Z", releases=2), NOW)
        self.assertEqual(r["verdict"], sg.MEDIUM)

    def test_lookalike_is_medium(self):
        r = sg.judge("npm", "lodahs", info(), NOW)
        self.assertEqual(r["verdict"], sg.MEDIUM)

    def test_low_downloads_is_medium(self):
        r = sg.judge("npm", "quiet-pkg", info(downloads=3), NOW)
        self.assertEqual(r["verdict"], sg.MEDIUM)

    def test_established_is_ok(self):
        r = sg.judge("pypi", "requests", info(), NOW)
        self.assertEqual(r["verdict"], sg.OK)

    def test_popular_name_itself_not_lookalike(self):
        self.assertIsNone(sg.lookalike("express", "npm"))
        self.assertEqual(sg.lookalike("expresss", "npm"), "express")
        self.assertEqual(sg.lookalike("scikitlearn", "pypi"), "scikit-learn")

    def test_edit_distance(self):
        self.assertEqual(sg.edit_distance("kitten", "sitting"), 3)
        self.assertEqual(sg.edit_distance("abc", "abc"), 0)


class LookupTests(unittest.TestCase):
    def test_pypi_parse(self):
        data = {"info": {"name": "Demo", "summary": "s"},
                "releases": {"1.0": [{"upload_time_iso_8601": "2020-05-01T00:00:00Z"}],
                             "0.9": [{"upload_time_iso_8601": "2019-01-01T00:00:00Z"}]}}
        got = sg.lookup_pypi("demo", get=lambda url: data)
        self.assertEqual(got["first_published"], "2019-01-01T00:00:00Z")
        self.assertEqual(got["releases"], 2)

    def test_pypi_missing(self):
        self.assertIsNone(sg.lookup_pypi("nope", get=lambda url: None))

    def test_npm_parse_and_scoped_url(self):
        urls = []

        def fake(url):
            urls.append(url)
            if "downloads" in url:
                return {"downloads": 99}
            return {"name": "@a/b", "time": {"created": "2018-01-01T00:00:00Z"}, "versions": {"1.0.0": {}}}

        got = sg.lookup_npm("@a/b", get=fake)
        self.assertEqual(got["weekly_downloads"], 99)
        self.assertIn("registry.npmjs.org/@a%2Fb", urls[0])


class CliTests(unittest.TestCase):
    def run_cli(self, *args):
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = sg.main(list(args))
        return code, buf.getvalue()

    def test_demo_offline(self):
        ex = os.path.join(ROOT, "examples")
        code, out = self.run_cli(os.path.join(ex, "ai-chat.md"), os.path.join(ex, "project", "requirements.txt"),
                                 os.path.join(ex, "project", "package.json"), "--offline", SNAP, "--now", "2026-12-16")
        self.assertEqual(code, 1)
        self.assertIn("4 high risk, 2 worth a look, 5 fine", out)
        self.assertIn("invoice-ocr-tools", out)

    def test_json_output(self):
        code, out = self.run_cli("--pip", "requests", "--offline", SNAP, "--now", "2026-12-16", "--json")
        self.assertEqual(code, 0)
        self.assertEqual(json.loads(out)["counts"]["ok"], 1)

    def test_strict_fails_on_medium(self):
        code, _ = self.run_cli("--npm", "expresss", "--offline", SNAP, "--now", "2026-12-16")
        self.assertEqual(code, 0)
        code, _ = self.run_cli("--npm", "expresss", "--offline", SNAP, "--now", "2026-12-16", "--strict")
        self.assertEqual(code, 1)

    def test_missing_file(self):
        code, _ = self.run_cli("does-not-exist.txt")
        self.assertEqual(code, 2)

    def test_nothing_found(self):
        code, out = self.run_cli("--offline", SNAP)
        self.assertEqual(code, 0)
        self.assertIn("No package names", out)

    def test_network_error_reported(self):
        def boom(name):
            raise OSError("offline")
        rep = sg.check([("pypi", "x", "t")], NOW, pypi=boom)
        self.assertEqual(len(rep["errors"]), 1)


if __name__ == "__main__":
    unittest.main()
