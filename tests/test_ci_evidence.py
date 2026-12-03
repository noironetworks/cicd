"""Exercise the real CLI with offline executables and local bare Git remotes."""
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
ENTRY = ROOT / "travis/ci_evidence.py"
FAKE = Path(__file__).parent / "fixtures/fake_evidence_tool.py"


class EvidenceCLI(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix="test-evidence-")
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.bin = self.root / "bin"
        self.bin.mkdir()
        for tool in ("docker", "trivy", "grype", "syft"):
            shutil.copyfile(FAKE, self.bin / tool)
            (self.bin / tool).chmod(0o755)
        self.env = dict(os.environ, PATH=str(self.bin) + os.pathsep + os.environ["PATH"],
                        TOOL_LOG=str(self.root / "tools.jsonl"),
                        TRAVIS_TAGGER="STATUS_CREDENTIAL_SENTINEL", GH_TOKEN="STATUS_CREDENTIAL_SENTINEL",
                        GITHUB_TOKEN="STATUS_CREDENTIAL_SENTINEL", PYPI_PASS="STATUS_CREDENTIAL_SENTINEL",
                        TEST_PYPI_PASS="STATUS_CREDENTIAL_SENTINEL")
        lock = self.root / "tools.lock.json"
        lock.write_text(json.dumps({"schema_version": 1, "platform": "any", "tools": {
            name: {"version": "fixture", "path": str(self.bin / name), "sha256": hashlib.sha256((self.bin / name).read_bytes()).hexdigest()}
            for name in ("grype", "trivy", "syft")}}))
        self.env["SCAN_TOOL_LOCK"] = str(lock)
        self.common = ["--release-tag", "6.1.1.8", "--source-repository", "noironetworks/aci-containers",
                       "--source-sha", "a" * 40, "--run-id", "123", "--run-url", "https://example.test/run/123",
                       "--trigger-tag", "6.1.1.8", "--upstream-id", "42"]

    def command(self, args, *, env=None, check=True, cwd=None):
        result = subprocess.run(args, env=env or self.env, cwd=cwd, text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        if check:
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        return result

    def cli(self, *args, **kw):
        return self.command([sys.executable, str(ENTRY), *map(str, args)], **kw)

    def git(self, *args, cwd=None):
        return self.command(["git", "-c", "user.name=Test", "-c", "user.email=test@example.test", *args], cwd=cwd).stdout.strip()

    def images(self, count=1, name="input"):
        directory = self.root / name
        directory.mkdir()
        rows = []
        for index in range(count):
            image = "image-" + str(index)
            reports = {}
            for kind in ("sbom", "cve", "cve-base"):
                filename = image + "-" + kind + ".txt"
                (directory / filename).write_text(f"{image} {kind}\nNAME VERSION SEVERITY\npackage 1 High\n\n")
                reports[kind] = filename
            rows.append({"registry": "quay.io/noiro", "image": image, "tag": "6.1.1.8.42",
                         "other_tags": ["6.1.1.8.42", "6.1.1.8.42.111226.123"],
                         "sha": "sha256:" + "e" * 64, "base_image": "ubuntu:24.04", "reports": reports})
        metadata = directory / "metadata.jsonl"
        metadata.write_text("\n".join(json.dumps(row) for row in rows) + "\n")
        return metadata

    def prepare(self, metadata=None, bundle_name="bundle"):
        metadata = metadata or self.images()
        bundle = self.root / bundle_name
        self.cli("prepare-images", "--metadata", metadata, "--bundle", bundle, *self.common)
        return bundle

    def test_expected_image_cohort_rejects_incomplete_duplicate_or_unexpected_metadata_before_tools(self):
        metadata = self.images(count=2)
        rows = [json.loads(line) for line in metadata.read_text().splitlines()]
        variants = (rows[:1], [rows[0], rows[0], rows[1]],
                    [rows[0], dict(rows[1], image="unexpected")])
        for index, values in enumerate(variants):
            with self.subTest(images=[row["image"] for row in values]):
                candidate = metadata.with_name(f"invalid-{index}.jsonl")
                candidate.write_text("\n".join(json.dumps(row) for row in values))
                bundle = self.root / f"invalid-bundle-{index}"
                result = self.cli("prepare-images", "--metadata", candidate, "--bundle", bundle,
                                  "--expected-images", "image-0,image-1", *self.common, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(bundle.exists())
                self.assertFalse((self.root / "tools.jsonl").exists())

        self.cli("prepare-images", "--metadata", metadata, "--bundle", self.root / "complete",
                 "--expected-images", "image-0,image-1", *self.common)
        partial = metadata.with_name("partial.jsonl")
        partial.write_text(json.dumps(rows[0]))
        bundle = self.prepare(partial, "partial-bundle")
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertEqual([row["name"] for row in manifest["records"]], ["image-0"])

    def remote(self):
        repo, checkout = self.root / "remote.git", self.root / "seed"
        self.git("init", "--bare", "--initial-branch=main", str(repo))
        self.git("clone", str(repo), str(checkout))
        (checkout / "docs/release_artifacts").mkdir(parents=True)
        (checkout / "docs/release_artifacts/releases.yaml").write_text(yaml.safe_dump({
            "custom-root": "keep", "releases": [{"release_tag": "older", "release_streams": []}]}))
        self.git("add", ".", cwd=checkout)
        self.git("commit", "-m", "initial", cwd=checkout)
        self.git("push", "origin", "main", cwd=checkout)
        return repo, checkout

    def publish(self, bundle, repo, **kw):
        args = []
        manifest = json.loads((bundle / "manifest.json").read_text())
        if manifest["kind"] == "package":
            expected = manifest["package_artifact"]
            receipt = {"schema_version": 1, "verified": True, "package": expected,
                       "index": "https://pypi.org" if expected["index"] == "pypi" else "https://test.pypi.org",
                       "source_sha": manifest["source"]["sha"], "cicd_commit": manifest["cicd"]["sha"],
                       "tag": manifest["run"]["trigger_tag"], **manifest.get("release_approval", {})}
            path = self.root / (bundle.name + "-receipt.json")
            path.write_text(json.dumps(receipt))
            args = ["--receipt", path]
        return self.cli("publish", "--bundle", bundle, "--repository", repo, "--branch", "main", *args, *self.expected_args(bundle), **kw)

    def consumer_aliases(self, records, tag):
        overrides = json.loads(self.env.get("MOCK_MANIFEST_DIGESTS", "{}"))
        digests = {}
        for record in records:
            image = record["name"]
            digests[image] = {}
            for key, registry in (("quay", "quay.io/noiro"), ("docker", "noiro")):
                digest = "sha256:" + record[key][0]["sha"]
                digests[image][key] = digest
                overrides[f"{registry}/{image}:{tag}"] = digest
        self.env["MOCK_MANIFEST_DIGESTS"] = json.dumps(overrides)
        return digests

    def release_approval(self, common, digests):
        path = self.root / "approval.json"
        path.write_text(json.dumps({
            "schema_version": 1, "tag": common[common.index("--trigger-tag") + 1],
            "source_sha": common[common.index("--source-sha") + 1],
            "cicd_commit": self.git("-C", str(ROOT), "rev-parse", "HEAD"),
            "tag_object": "d" * 40, "input_lock_sha256": "c" * 64,
            "status_image_digests": digests,
        }))
        return ["--authorization", path]

    def expected_args(self, bundle):
        manifest = json.loads((bundle / "manifest.json").read_text())
        return ["--expected-release-tag", manifest["release_tag"], "--expected-kind", manifest["kind"],
                "--expected-stream", manifest["stream"], "--expected-source-repository", manifest["source"]["repository"],
                "--expected-source-sha", manifest["source"]["sha"], "--expected-cicd-sha", manifest["cicd"]["sha"],
                "--expected-run-id", manifest["run"]["id"], "--expected-images", ",".join(record["name"] for record in manifest["records"] + manifest.get("failed_records", []))]

    def test_eight_image_reports_digests_and_status_noop(self):
        bundle = self.prepare(self.images(8))
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertEqual(len(manifest["records"]), 8)
        self.assertEqual(len(manifest["observations"]), 40)
        self.assertEqual(len(manifest["files"]), 48)
        for index, record in enumerate(manifest["records"]):
            content = (bundle / "artifacts/docs" / record["cve"]).read_text()
            self.assertIn(f"image-{index} cve", content)
            self.assertEqual(record["severity"][0]["H"], 1)
            self.assertEqual(record["quay"][0]["sha"], hashlib.sha256(
                f"quay.io/noiro/image-{index}:6.1.1.8.42.z".encode()).hexdigest())
        before = (self.root / "tools.jsonl").read_text()
        repo, checkout = self.remote()
        self.publish(bundle, repo)
        head = self.git("--git-dir", str(repo), "rev-parse", "main")
        self.publish(bundle, repo)
        self.assertEqual(head, self.git("--git-dir", str(repo), "rev-parse", "main"))
        self.assertEqual(before, (self.root / "tools.jsonl").read_text(), "publisher executed a scanner or Docker")
        data = yaml.safe_load(self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml"))
        self.assertEqual(data["custom-root"], "keep")
        self.assertEqual(len(data["releases"]), 2)
        self.assertEqual(len(data["releases"][-1]["release_streams"][0]["container_images"]), 8)
        commit_log = self.git("--git-dir", str(repo), "log", "-1", "--format=%B")
        self.assertIn("ImageId: sha256:" + "e" * 64, commit_log)
        self.assertIn("CICD: " + manifest["cicd"]["sha"], commit_log)
        self.assertIn("Run: https://github.com/noironetworks/aci-containers/actions/runs/123", commit_log)
        self.assertNotIn("https://example.test/run/123", commit_log)

    def test_legacy_reports_prepare_without_reexecuting_scanners(self):
        env = dict(self.env, FAIL_TRIVY="1")
        result = self.cli("prepare-images", "--metadata", self.images(), "--bundle", self.root / "bad", *self.common, env=env, check=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        manifest = json.loads((self.root / "bad/manifest.json").read_text())
        self.assertNotIn("scan", manifest["records"][0], "default fatal mode must retain the legacy public schema")

    def test_unsafe_report_paths_fail_before_scanning(self):
        metadata = self.images()
        row = json.loads(metadata.read_text())
        for bad in ("../outside", "/tmp/absolute", "reports/../../outside"):
            row["reports"]["cve"] = bad
            metadata.write_text(json.dumps(row))
            result = self.cli("prepare-images", "--metadata", metadata, "--bundle", self.root / "bad", *self.common, check=False)
            self.assertNotEqual(result.returncode, 0)
        (metadata.parent / "link.txt").symlink_to(metadata.parent / "image-0-cve.txt")
        row["reports"]["cve"] = "link.txt"
        metadata.write_text(json.dumps(row))
        self.assertNotEqual(self.cli("prepare-images", "--metadata", metadata, "--bundle", self.root / "bad", *self.common, check=False).returncode, 0)
        self.assertFalse((self.root / "tools.jsonl").exists())

    def test_corruption_and_path_escape_cannot_write_git(self):
        bundle = self.prepare()
        repo, checkout = self.remote()
        before = self.git("--git-dir", str(repo), "rev-parse", "main")
        manifest = json.loads((bundle / "manifest.json").read_text())
        artifact = bundle / "artifacts" / manifest["files"][0]["path"]
        artifact.write_text("corrupted")
        self.assertNotEqual(self.publish(bundle, repo, check=False).returncode, 0)
        self.assertEqual(before, self.git("--git-dir", str(repo), "rev-parse", "main"))
        manifest["files"][0]["path"] = "../outside"
        (bundle / "manifest.json").write_text(json.dumps(manifest))
        self.assertNotEqual(self.publish(bundle, repo, check=False).returncode, 0)
        self.assertEqual(before, self.git("--git-dir", str(repo), "rev-parse", "main"))

    def test_package_z_real_artifact_and_run_log(self):
        artifact = self.root / "acc_provision-6.1.1.8.tar.gz"
        artifact.write_bytes(b"prepared-package-bytes")
        bundle = self.root / "package"
        self.cli("prepare-package", "--artifact", artifact, "--bundle", bundle,
                 "--mode", "z", "--version", "6.1.1.8.dev1", "--registry", "https://test.pypi.org/project/acc-provision/6.1.1.8.dev1/#files", *self.common)
        repo, checkout = self.remote()
        self.publish(bundle, repo)
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertEqual(manifest["kind"], "package")
        self.assertEqual(manifest["package"][0]["tag"], "6.1.1.8.dev1")
        self.assertFalse((self.root / "tools.jsonl").exists())

    def test_remote_write_failure_is_visible(self):
        bundle = self.prepare()
        repo, checkout = self.remote()
        hook = repo / "hooks/pre-receive"
        hook.write_text("#!/bin/sh\nexit 1\n")
        hook.chmod(0o755)
        before = self.git("--git-dir", str(repo), "rev-parse", "main")
        result = self.publish(bundle, repo, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(before, self.git("--git-dir", str(repo), "rev-parse", "main"))

    def test_production_image_status_rechecks_freshness_before_each_push(self):
        bundle = self.prepare()
        repo, _ = self.remote()
        before = self.git("--git-dir", str(repo), "rev-parse", "main")
        manifest = json.loads((bundle / "manifest.json").read_text())
        source, producer = manifest["source"], manifest["run"]
        official = "https://github.com/noironetworks/cicd-status.git"
        trace = self.root / "status-operations"
        env = dict(self.env, CI_IMAGE_WORKFLOW="aci-containers-images.yml", CI_EXPECTED_TAG_OBJECT="b" * 40,
                   GHA_TRIGGER_TAG=producer["trigger_tag"], GITHUB_REPOSITORY=source["repository"],
                   TRAVIS_COMMIT=source["sha"], GITHUB_RUN_ID=producer["id"],
                   GITHUB_RUN_ATTEMPT=str(int(producer["attempt"]) + 1), FIXTURE_REMOTE=str(repo),
                   FIXTURE_TRACE=str(trace), FIXTURE_OFFICIAL=official)
        # Keep all evidence and local Git operations real. Only redirect the
        # official URL and model a stale run or a Git conflict.
        program = """
import os, sys
from pathlib import Path
entry = Path(sys.argv.pop(1))
sys.path.insert(0, str(entry.parent))
import ci_evidence
mode = os.environ["FIXTURE_MODE"]
trace = Path(os.environ["FIXTURE_TRACE"])
real_run = ci_evidence.run

def record(operation):
    with trace.open("a") as handle:
        handle.write(operation + "\\n")

def check_current(self):
    record("check")
    if mode == "stale" or (mode == "conflict" and trace.read_text().count("check") > 1):
        raise ValueError("a newer image run owns the release tag")

def git_run(command, **kwargs):
    assert "GITHUB_TOKEN" not in kwargs["env"]
    if "clone" in command:
        command = [os.environ["FIXTURE_REMOTE"] if arg == os.environ["FIXTURE_OFFICIAL"] else arg for arg in command]
    if "push" in command:
        record("push")
        if mode == "conflict":
            raise ci_evidence.EvidenceError("simulated concurrent status update")
    if "ls-remote" in command:
        return "f" * 40 + "\\trefs/heads/main\\n"
    return real_run(command, **kwargs)

ci_evidence.PublicationGuard.check = check_current
ci_evidence.run = git_run
sys.exit(ci_evidence.main())
"""
        for mode, operations in (("stale", ["check"]), ("conflict", ["check", "push", "check"]),
                                 ("current", ["check", "push"])):
            with self.subTest(mode=mode):
                trace.write_text("")
                args = ["publish", "--bundle", str(bundle), "--repository", official,
                        "--branch", "main", *self.expected_args(bundle)]
                result = self.command([sys.executable, "-c", program, str(ENTRY), *args],
                                      env=dict(env, FIXTURE_MODE=mode), check=False)
                self.assertEqual(result.returncode == 0, mode == "current", result.stderr)
                self.assertEqual(trace.read_text().splitlines(), operations)
                if mode != "current":
                    self.assertIn("verified current release tag and run", result.stderr)
                    self.assertEqual(self.git("--git-dir", str(repo), "rev-parse", "main"), before)

    def test_publisher_rejects_exotic_transports_before_git(self):
        bundle = self.prepare()
        wrapper = self.bin / "git"
        marker = self.root / "git-was-run"
        wrapper.write_text("#!/bin/sh\ntouch '" + str(marker) + "'\nexit 99\n")
        wrapper.chmod(0o755)
        for repository in ("ext::sh -c touch /tmp/never", "ssh://git@github.com/noironetworks/cicd-status.git",
                           "git@github.com:noironetworks/cicd-status.git", "git://github.com/noironetworks/cicd-status.git",
                           "https://token@github.com/noironetworks/cicd-status.git", "https://example.test/repo.git"):
            self.assertNotEqual(self.publish(bundle, repository, check=False).returncode, 0)
        self.assertFalse(marker.exists())

    def offline_image_publication(self, env, directory):
        # The shell entrypoint and image checks remain real. Stub only the
        # release guard's control-plane check (covered in test_scan_result).
        wrapper = self.bin / "python3"
        wrapper.write_text(f"#!{sys.executable}\n"
                           "import os, pathlib, sys\n"
                           "entry = pathlib.Path(sys.argv[1])\n"
                           "if entry.name != 'image_publication.py':\n"
                           "    os.execv(sys.executable, [sys.executable, *sys.argv[1:]])\n"
                           "sys.path.insert(0, str(entry.parent))\n"
                           "from image_publication import PublicationGuard, main\n"
                           "PublicationGuard.check = lambda self: None\n"
                           "sys.argv.pop(0)\n"
                           "main()\n")
        wrapper.chmod(0o755)
        return dict(env, GHA_TRIGGER_TAG=env["TRAVIS_TAG"], CI_EXPECTED_TAG_OBJECT="a" * 40,
                    TRAVIS_COMMIT="b" * 40, GITHUB_REPOSITORY="fixtures/images", CI_IMAGE_WORKFLOW="images.yml",
                    GITHUB_RUN_ID="123", GITHUB_RUN_ATTEMPT="1", MOCK_PUBLISH_REGISTRY=str(directory / "registry.json"))

    def test_real_push_entrypoint_snapshots_before_next_image(self):
        artifacts = self.root / "artifacts"
        env = dict(self.env, GITHUB_ACTIONS="true", CI_EVIDENCE_MODE="prepared-v1", CI_SCAN_POLICY="advisory", GHA_DATE_TAG="111226", TRAVIS_TAG="6.1.1.8",
                   UPSTREAM_ID="42", TRAVIS_BUILD_NUMBER="123", CI_ARTIFACT_DIR=str(artifacts),
                   GRYPE_BIN=str(self.bin / "grype"), QUAY_NOIRO_DOCKER_CONFIG=str(self.root / "quay"), DYNAMIC_IMAGE_IDS="1")
        env = self.offline_image_publication(env, artifacts)
        for index in range(8):
            self.command(["bash", str(ROOT / "travis/push-images.sh"), "quay.io/noirolabs",
                          f"image-{index}", "6.1.1.8.42", "6.1.1.8.42,6.1.1.8.42.111226.123",
                          f"base-{index}:1"], env=env)
        metadata = artifacts / "image-metadata.jsonl"
        rows = [json.loads(line) for line in metadata.read_text().splitlines()]
        self.assertEqual(len(rows), 8)
        for index, row in enumerate(rows):
            for kind, path in row["reports"].items():
                text = (artifacts / path).read_text()
                self.assertTrue(text)
            self.assertEqual(row["scan"]["base"]["state"], "unavailable", "a postbuild argument is not base provenance")
            self.assertEqual(row["publication"]["state"], "complete")
        self.assertEqual(len({(artifacts / row["reports"]["sbom"]).read_text() for row in rows}), 8)
        elsewhere = self.root / "different-working-directory"
        elsewhere.mkdir()
        bundle = self.root / "bundle"
        self.cli("prepare-images", "--metadata", metadata, "--bundle", bundle, *self.common, cwd=elsewhere)
        manifest = json.loads((bundle / "manifest.json").read_text())
        repo, checkout = self.remote()
        self.publish(bundle, repo)
        for record in manifest["records"]:
            published = self.git("--git-dir", str(repo), "show", "main:docs/" + record["sbom"])
            retained = (bundle / "artifacts/docs" / record["sbom"]).read_text().strip()
            self.assertEqual(published, retained)

    def test_two_concurrent_writers_retry_fresh_clone_without_rescan(self):
        first = self.prepare(self.images(name="first"), "bundle-first")
        metadata = self.images(name="second")
        row = json.loads(metadata.read_text())
        row["image"] = "second-image"
        metadata.write_text(json.dumps(row))
        second = self.prepare(metadata, "bundle-second")
        repo, checkout = self.remote()
        gate = self.root / "gate"
        gate.mkdir()
        real_git = shutil.which("git")
        wrapper = self.bin / "git"
        wrapper.write_text("#!/usr/bin/env python3\nimport os,pathlib,subprocess,sys,time\n"
                           "gate=pathlib.Path(os.environ['CONFLICT_GATE'])\n"
                           "if 'push' in sys.argv and not (gate/'done').exists():\n"
                           " try:\n  (gate/'leader').mkdir()\n  leader=True\n"
                           " except FileExistsError:\n  leader=False\n  (gate/'follower').touch()\n"
                           " deadline=time.monotonic()+15\n"
                           " while not (gate/('follower' if leader else 'done')).exists():\n"
                           "  if time.monotonic()>deadline: sys.exit(99)\n  time.sleep(.02)\n"
                           f" result=subprocess.run([{real_git!r},*sys.argv[1:]])\n"
                           " if leader: (gate/'done').touch()\n sys.exit(result.returncode)\n"
                           f"os.execv({real_git!r},[{real_git!r},*sys.argv[1:]])\n")
        wrapper.chmod(0o755)
        env = dict(self.env, CONFLICT_GATE=str(gate))
        before = (self.root / "tools.jsonl").read_text()
        processes = [subprocess.Popen([sys.executable, str(ENTRY), "publish", "--bundle", str(bundle),
                                       "--repository", str(repo), "--branch", "main", *map(str, self.expected_args(bundle))], env=env,
                                      stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                     for bundle in (first, second)]
        results = [process.communicate(timeout=30) for process in processes]
        for process, (out, error) in zip(processes, results):
            self.assertEqual(process.returncode, 0, out + error)
        self.assertTrue(any("reapplying" in error for _, error in results), results)
        self.assertEqual(before, (self.root / "tools.jsonl").read_text())
        # Avoid fixture gate for verification commands.
        wrapper.unlink()
        data = yaml.safe_load(self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml"))
        records = data["releases"][-1]["release_streams"][0]["container_images"]
        self.assertEqual({record["name"] for record in records}, {"image-0", "second-image"})
        self.assertEqual(self.git("--git-dir", str(repo), "rev-list", "--count", "main"), "3")

    def test_release_package_recovers_historical_image_reports(self):
        first = self.prepare()
        original = json.loads((first / "manifest.json").read_text())["records"]
        repo, checkout = self.remote()
        self.publish(first, repo)
        metadata = self.images(name="replacement")
        row = json.loads(metadata.read_text())
        row["sha"] = "sha256:" + "f" * 64
        metadata.write_text(json.dumps(row))
        (metadata.parent / "image-0-cve.txt").write_text("replacement evidence\n")
        self.common[self.common.index("--run-id") + 1] = "124"
        self.env["FAKE_IMAGE_ID"] = "f" * 64
        self.env["MOCK_MANIFEST_DIGESTS"] = json.dumps({
            "quay.io/noiro/image-0:6.1.1.8.42.z": "sha256:" + "b" * 64,
            "noiro/image-0:6.1.1.8.42.z": "sha256:" + "c" * 64,
        })
        self.common[self.common.index("--run-id") + 1] = "124"
        second = self.prepare(metadata, "replacement-bundle")
        self.env.pop("FAKE_IMAGE_ID")
        self.publish(second, repo)
        self.git("pull", "--ff-only", cwd=checkout)
        artifact = self.root / "acc_provision-6.1.1.8.tar.gz"
        artifact.write_bytes(b"package")
        bundle = self.root / "release"
        digests = self.consumer_aliases(original, "6.1.1.8.42")
        self.cli("prepare-package", "--artifact", artifact, "--bundle", bundle, "--mode", "release",
                 "--version", "6.1.1.8", "--registry", "https://pypi.org/project/acc-provision/6.1.1.8/#files",
                 "--status-checkout", checkout, *self.release_approval(self.common, digests), *self.common)
        manifest = json.loads((bundle / "manifest.json").read_text())
        record = manifest["records"][0]
        self.assertIn("image-0 cve", (bundle / "artifacts/docs" / record["cve"]).read_text())
        self.assertNotIn("replacement evidence", (bundle / "artifacts/docs" / record["cve"]).read_text())
        self.assertEqual(record["severity"][0]["H"], 1)
        before = (self.root / "tools.jsonl").read_text()
        self.publish(bundle, repo)
        self.assertEqual(before, (self.root / "tools.jsonl").read_text())


if __name__ == "__main__":
    unittest.main()
