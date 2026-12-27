#!/usr/bin/env python3
"""Exercise the real KyPost draft-release publication shell block without signing keys or GitHub writes."""
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = Path(__file__).resolve().parents[1]


def step(name):
    lines = (ROOT / ".github/workflows/release.yml").read_text().splitlines()
    start = next(
        i for i, line in enumerate(lines)
        if line.strip() == f"- name: {name}"
    )
    start = next(i for i in range(start, len(lines)) if lines[i].strip() == "run: |") + 1
    script = []
    for line in lines[start:]:
        if line and not line.startswith("          "):
            break
        script.append(line[10:])
    return "\n".join(script)


def publication():
    return step("Create tag, stage draft release, and verify asset digests")


class SignedBundleTest(unittest.TestCase):
    """Runs the bundle check of the signing step against rows in jarsigner's own column format."""

    FINGERPRINT = "ab" * 32

    def check(self, flags):
        script = step("Sign Play bundle and all four APKs and verify signatures and certificate fingerprint")
        head = 'python3 - "${aab_out}" "${EXPECTED_CERT_SHA256}" <<\'PY\'\n'
        self.assertEqual(script.count(head), 1)
        block = script.split(head, 1)[1].split("\nPY\n", 1)[0]
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sizes = {"small.pb": 628, "five.pb": 99999, "six.dex": 100000, "seven.dex": 2250224, "map file": 21702864}
            with zipfile.ZipFile(root / "app.aab", "w") as bundle:
                for name in sizes:
                    bundle.writestr(name, "x")
            rows = [f"{flags.get(name, 'sm')}    {size:>6} Wed Dec 31 19:00:00 EST 1969 {name}"
                    for name, size in sizes.items()]
            (root / "rows").write_text("\n".join(rows + ["", "jar verified.", ""]))
            (root / "bin").mkdir()
            for tool, body in (("jarsigner", f"cat '{root}/rows'"), ("keytool", f"echo 'SHA256: {self.FINGERPRINT}'")):
                (root / "bin" / tool).write_text(f"#!/bin/sh\n{body}\n")
                (root / "bin" / tool).chmod(0o755)
            return subprocess.run(
                [sys.executable, "-c", block, str(root / "app.aab"), self.FINGERPRINT],
                env=dict(os.environ, PATH=f"{root}/bin:{os.environ['PATH']}"), capture_output=True, text=True,
            )

    def test_reads_entries_of_every_size(self):
        result = self.check({})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("5 entries signed", result.stdout)

    def test_refuses_an_entry_that_is_not_signed(self):
        for name in ("small.pb", "seven.dex"):
            for flags in ("? ", "  ", " m"):
                result = self.check({name: flags})
                self.assertNotEqual(result.returncode, 0, (name, flags))
                self.assertIn(name, result.stderr)

    def test_apksigner_writes_no_extra_file(self):
        # With v4 on, apksigner leaves an .idsig beside each APK, and publishing accepts only the listed assets.
        script = step("Sign Play bundle and all four APKs and verify signatures and certificate fingerprint")
        self.assertEqual(script.count('"${apksigner}" sign'), 1)
        self.assertIn("--v4-signing-enabled false", script)


class PublicationTest(unittest.TestCase):
    def run_publication(self, *, tag_create_status=201, upload_exit=0):
        with tempfile.TemporaryDirectory() as directory:
            work = Path(directory)
            dist = work / "release-dist"
            dist.mkdir()
            expected_assets = [
                "kypost-v0.6.1.2.apk", "kypost-v0.6.1.2.apk.sha256",
                "krotri-fdroid-v0.6.1.2.apk", "krotri-fdroid-v0.6.1.2.apk.sha256",
                "kypost-ky-github-v0.6.1.2.apk", "kypost-ky-github-v0.6.1.2.apk.sha256",
                "kypost-fdroid-v0.6.1.2.apk", "kypost-fdroid-v0.6.1.2.apk.sha256",
                "kypost-v0.6.1.2.intoto.jsonl",
            ]
            assets_json = []
            for name in expected_assets:
                data = f"fixture-{name}".encode()
                (dist / name).write_bytes(data)
                assets_json.append({
                    "name": name,
                    "state": "uploaded",
                    "size": len(data),
                    "digest": f"sha256:{hashlib.sha256(data).hexdigest()}",
                })
            (work / "assets.json").write_text(json.dumps(assets_json))

            sha = "a" * 40
            curl_bin = work / "curl"
            curl_bin.write_text("""#!/usr/bin/env python3
import os, sys
out_path = None
for i, a in enumerate(sys.argv):
    if a == "-o" and i + 1 < len(sys.argv):
        out_path = sys.argv[i + 1]
if out_path:
    with open(out_path, "w") as f:
        f.write('{"ref":"refs/tags/v0.6.1.2"}')
sys.stdout.write(os.environ["TAG_CREATE_STATUS"])
""")
            curl_bin.chmod(0o700)

            gh_bin = work / "gh"
            gh_bin.write_text("""#!/usr/bin/env python3
import json, os, sys
with open(os.environ["CALLS"], "a") as out:
    out.write(json.dumps(sys.argv[1:]) + "\\n")
args = sys.argv[1:]
if args[0] == "api":
    url = args[1]
    if "/compare/" in url:
        print("identical")
        sys.exit(0)
    if "/git/ref/tags/" in url:
        print("commit" if ".object.type" in args else os.environ["GITHUB_SHA"])
        sys.exit(0)
    if "/releases/42" in url:
        assets = json.loads(open(os.environ["ASSETS_JSON"]).read())
        print(json.dumps({"id": 42, "draft": True, "tag_name": os.environ["TAG"], "assets": assets}))
        sys.exit(0)
if args[:2] == ["release", "create"]:
    sys.exit(0)
if args[:2] == ["release", "view"]:
    print("42")
    sys.exit(0)
if args[:2] == ["release", "upload"]:
    sys.exit(int(os.environ["UPLOAD_EXIT"]))
sys.exit(3)
""")
            gh_bin.chmod(0o700)

            env = dict(
                os.environ,
                PATH=str(work) + os.pathsep + os.environ["PATH"],
                CALLS=str(work / "calls"),
                ASSETS_JSON=str(work / "assets.json"),
                TAG_CREATE_STATUS=str(tag_create_status),
                UPLOAD_EXIT=str(upload_exit),
                TAG="v0.6.1.2",
                REPO="Busnes-app/fixture",
                GITHUB_SHA=sha,
                GH_TOKEN="fake",
                RUNNER_TEMP=str(work),
            )
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", publication()],
                cwd=work, env=env, capture_output=True, text=True,
            )
            calls_file = work / "calls"
            calls = [json.loads(ln) for ln in calls_file.read_text().splitlines()] if calls_file.exists() else []
            return result, calls

    def test_creates_verified_draft_release_with_all_nine_assets(self):
        result, calls = self.run_publication()
        self.assertEqual(result.returncode, 0, result.stderr)
        create_call = next(c for c in calls if c[:2] == ["release", "create"])
        self.assertIn("--verify-tag", create_call)
        self.assertIn("--draft", create_call)
        upload_call = next(c for c in calls if c[:2] == ["release", "upload"])
        uploaded_names = sorted(Path(arg).name for arg in upload_call[3:] if arg.startswith("release-dist/"))
        self.assertEqual(len(uploaded_names), 9)
        self.assertNotIn("--clobber", upload_call)
        # KyPost intentionally leaves the release as a draft (no PATCH draft=false).
        self.assertFalse(any("PATCH" in c for c in calls))

    def test_refuses_when_tag_already_exists(self):
        result, calls = self.run_publication(tag_create_status=422)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(any(c[:2] == ["release", "create"] for c in calls))

    def test_upload_failure_stops_before_verification(self):
        result, _ = self.run_publication(upload_exit=1)
        self.assertNotEqual(result.returncode, 0)


if __name__ == "__main__":
    unittest.main()
