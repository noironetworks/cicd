"""Run advisory collectors and publishers as real entrypoints, entirely offline."""
from contextlib import nullcontext, redirect_stderr, redirect_stdout
import io
import os
import json
from pathlib import Path
import re
import subprocess
import sys
import unittest
from unittest.mock import MagicMock, Mock, patch
import yaml

import test_ci_evidence as evidence_fixture
ROOT = evidence_fixture.ROOT
sys.path.insert(0, str(ROOT / "travis"))
import image_publication
sys.path.pop(0)


class ScanCLI(unittest.TestCase):
    def setUp(self):
        evidence_fixture.EvidenceCLI.setUp(self)
        self.common.extend(["--run-number", "123", "--run-attempt", "1"])

    command = evidence_fixture.EvidenceCLI.command
    git = evidence_fixture.EvidenceCLI.git
    remote = evidence_fixture.EvidenceCLI.remote
    prepare = evidence_fixture.EvidenceCLI.prepare
    images = evidence_fixture.EvidenceCLI.images
    publish = evidence_fixture.EvidenceCLI.publish
    cli = evidence_fixture.EvidenceCLI.cli
    expected_args = evidence_fixture.EvidenceCLI.expected_args

    def collect(self, mode="ok", timeout="5", lock=None):
        output = self.root / ("scan-" + mode)
        env = dict(self.env, SCAN_FIXTURE_MODE=mode)
        self.command([sys.executable, str(ROOT / "travis/scan_result.py"), "collect",
                      "--image-ref", "quay.io/noiro/image-0:build", "--output", str(output),
                      "--lock", str(lock or self.env["SCAN_TOOL_LOCK"]), "--timeout", timeout], env=env)
        return json.loads((output / "scan.json").read_text()), output

    def push(self, *, mode="ok", failure=None, name="image-0", policy="advisory", artifacts=None, guard_error=None,
             registry=None, real_guard=False):
        artifacts = artifacts or self.root / ("push-" + mode + ("-failure" if failure else "") + "-" + name)
        run_number = self.env["GITHUB_RUN_NUMBER"] if real_guard else "123"
        dated_tag = "6.1.1.8.42.111226." + run_number
        env = dict(self.env, GITHUB_ACTIONS="true", CI_EVIDENCE_MODE="prepared-v1", GHA_DATE_TAG="111226", TRAVIS_TAG="6.1.1.8",
                   UPSTREAM_ID="42", TRAVIS_BUILD_NUMBER=run_number, CI_ARTIFACT_DIR=str(artifacts),
                   SCAN_FIXTURE_MODE=mode, QUAY_NOIRO_DOCKER_CONFIG=str(self.root / "quay"),
                   MOCK_PUBLISH_REGISTRY=str(registry or artifacts / "registry.json"))
        if policy is not None:
            env["CI_SCAN_POLICY"] = policy
        else:
            env.pop("CI_SCAN_POLICY", None)
        if failure:
            env["FAIL_PUSH_MATCH"] = failure
        argv = ["image_publication.py", "--artifacts", str(artifacts), "--registry", "quay.io/noirolabs",
                "--image", name, "--tag", "6.1.1.8.42", "--other-tags", "6.1.1.8.42," + dated_tag,
                "--base-image", "incorrect-postbuild-base:1", "--z-tag", "6.1.1.8.42.z",
                "--dated-tag", dated_tag, "--quay-config", env["QUAY_NOIRO_DOCKER_CONFIG"]]
        stdout, stderr = io.StringIO(), io.StringIO()
        guard = Mock()
        guard.check.side_effect = guard_error
        guard_context = nullcontext() if real_guard else patch.object(image_publication, "PublicationGuard", return_value=guard)
        with patch.dict(os.environ, env, clear=True), patch.object(sys, "argv", argv), \
             guard_context, \
             redirect_stdout(stdout), redirect_stderr(stderr), self.assertRaises(SystemExit) as exit_code:
            image_publication.main()
        return subprocess.CompletedProcess(argv, exit_code.exception.code, stdout.getvalue(), stderr.getvalue()), artifacts

    def test_valid_zero_is_success_and_missing_base_is_unknown(self):
        data, output = self.collect("zero")
        self.assertEqual(data["image"]["state"], "ok")
        self.assertEqual(data["image"]["counts"], dict.fromkeys("CHMLU", 0))
        self.assertEqual(data["image"]["last_success"]["counts"], dict.fromkeys("CHMLU", 0))
        self.assertEqual(data["base"]["state"], "unavailable")
        self.assertNotIn("counts", data["base"])
        self.assertNotIn("last_success", data["base"])

    def test_empty_malformed_and_mismatched_outputs_never_become_zero(self):
        for mode in ("empty", "malformed", "digest-mismatch"):
            data, output = self.collect(mode)
            self.assertEqual(data["image"]["state"], "error", mode)
            self.assertNotIn("counts", data["image"])
            self.assertNotIn("last_success", data["image"])
            self.assertTrue((output / "cve.txt").exists())

    def test_timeout_is_advisory_with_no_current_counts(self):
        data, output = self.collect("timeout", ".1")
        self.assertEqual(data["image"]["reason"], "scanner-timeout")
        self.assertEqual(data["image"]["state"], "error")
        self.assertNotIn("counts", data["image"])

    def test_install_failure_and_unsupported_platform_are_explicit(self):
        original = json.loads(Path(self.env["SCAN_TOOL_LOCK"]).read_text())
        for mode, expected in (("missing", "unavailable"), ("platform", "unsupported")):
            lock = json.loads(json.dumps(original))
            if mode == "missing":
                for item in lock["tools"].values():
                    item["path"] = str(self.root / "uninstalled")
            else:
                lock["platform"] = "unsupported-test-platform"
            path = self.root / (mode + ".json")
            path.write_text(json.dumps(lock))
            data, output = self.collect(mode, lock=path)
            self.assertEqual(data["image"]["state"], expected)
            self.assertNotIn("counts", data["image"])
            self.assertEqual(data["sbom"]["state"], "unavailable")

    def test_hash_mismatched_local_tool_is_never_executed(self):
        lock = json.loads(Path(self.env["SCAN_TOOL_LOCK"]).read_text())
        for item in lock["tools"].values():
            item["sha256"] = "0" * 64
        path = self.root / "wrong-hash.json"
        path.write_text(json.dumps(lock))
        data, output = self.collect("bad-hash", lock=path)
        self.assertEqual(data["image"]["state"], "unavailable")
        tools = [json.loads(line)["tool"] for line in (self.root / "tools.jsonl").read_text().splitlines()]
        self.assertEqual(tools, ["docker"])

    def test_advisory_scan_error_cannot_block_image_publication_or_status(self):
        result, artifacts = self.push(mode="malformed")
        self.assertEqual(result.returncode, 0, result.stderr)
        row = json.loads((artifacts / "image-metadata.jsonl").read_text())
        self.assertEqual(row["publication"]["state"], "complete")
        self.assertEqual(row["scan"]["image"]["state"], "error")
        bundle = self.prepare(artifacts / "image-metadata.jsonl")
        manifest = json.loads((bundle / "manifest.json").read_text())
        record = manifest["records"][0]
        self.assertNotIn("severity", record)
        self.assertNotIn("sha", record["base-image"][0], "postbuild base argument must never invent provenance")
        repo, checkout = self.remote()
        self.publish(bundle, repo)
        status = self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml")
        self.assertIn("scanner-install-or-report-invalid", status)

    def test_unmigrated_gha_path_retains_fatal_scanner_policy(self):
        artifacts = self.root / "legacy-artifacts"
        env = dict(self.env, GITHUB_ACTIONS="true", GHA_DATE_TAG="111226", TRAVIS_TAG="6.1.1.8",
                   UPSTREAM_ID="42", TRAVIS_BUILD_NUMBER="123", CI_ARTIFACT_DIR=str(artifacts),
                   GRYPE_BIN=str(self.bin / "grype"), SCAN_FIXTURE_MODE="exec-failure",
                   QUAY_NOIRO_DOCKER_CONFIG=str(self.root / "quay"))
        result = self.command(["bash", str(ROOT / "travis/push-images.sh"), "quay.io/noirolabs", "image-0",
                               "6.1.1.8.42", "6.1.1.8.42,6.1.1.8.42.111226.123", "base:1"], env=env, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((artifacts / "image-metadata.jsonl").exists())
        log = [json.loads(line) for line in (self.root / "tools.jsonl").read_text().splitlines()]
        self.assertFalse(any(item["tool"] == "docker" and item["args"][0] == "push" for item in log))

    def test_prepared_default_fatal_keeps_errors_but_stops_before_push(self):
        result, artifacts = self.push(mode="malformed", policy=None)
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads((artifacts / "publication/image-0.json").read_text())
        self.assertEqual(receipt["critical_failure"], "fatal-scan-policy-failed")
        self.assertEqual(receipt["scan_policy"], "fatal")
        self.assertFalse(receipt["attempts"])
        bundle = self.prepare(artifacts / "image-metadata.jsonl")
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertFalse(manifest["records"])
        record = manifest["failed_records"][0]
        self.assertNotIn("scan", record)
        self.assertNotIn("scan-tools", record)
        self.assertFalse(record["quay"])

    def test_fatal_failed_run_retains_good_public_record_and_reports(self):
        metadata = self.images()
        first = self.prepare(metadata)
        repo, checkout = self.remote()
        self.publish(first, repo)
        prior = self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml")
        original_report = self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/6.1.1.8/z/image-0/6.1.1.8-cve.txt")
        result, artifacts = self.push(mode="malformed", policy=None)
        self.assertNotEqual(result.returncode, 0)
        self.common[self.common.index("--run-id") + 1] = "124"
        failed = self.prepare(artifacts / "image-metadata.jsonl", "failed-bundle")
        self.publish(failed, repo)
        self.assertEqual(prior, self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml"))
        self.assertEqual(original_report, self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/6.1.1.8/z/image-0/6.1.1.8-cve.txt"))
        paths = self.git("--git-dir", str(repo), "ls-tree", "-r", "--name-only", "main")
        self.assertIn("/failures/124-1/6.1.1.8-publication.json", paths)

    def test_advisory_publication_failures_retain_good_current_record_and_report_bytes(self):
        result, artifacts = self.push()
        self.assertEqual(result.returncode, 0, result.stderr)
        good = self.prepare(artifacts / "image-metadata.jsonl")
        repo, checkout = self.remote()
        self.publish(good, repo)
        prior = self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml")
        files = json.loads((good / "manifest.json").read_text())["files"]
        blobs = {item["path"]: self.git("--git-dir", str(repo), "rev-parse", "main:" + item["path"])
                 for item in files}
        failures = (("failed", "quay.io/noirolabs/image-0:6.1.1.8.42.111226.123"),
                    ("partial", "docker.io/noiro/image-0:6.1.1.8.42.111226.123"))
        for index, (state, reference) in enumerate(failures):
            with self.subTest(publication=state):
                run_id = str(124 + index)
                self.common[self.common.index("--run-id") + 1] = run_id
                result, artifacts = self.push(failure=reference, artifacts=self.root / state)
                self.assertNotEqual(result.returncode, 0)
                bundle = self.prepare(artifacts / "image-metadata.jsonl", state + "-bundle")
                manifest = json.loads((bundle / "manifest.json").read_text())
                self.assertFalse(manifest["records"])
                self.assertFalse(manifest["images"])
                record = manifest["failed_records"][0]
                self.assertEqual(record["publication"]["state"], state)
                for kind in ("sbom", "cve", "build-logs"):
                    self.assertIn(f"/failures/{run_id}-1/", record[kind])
                self.publish(bundle, repo)
                self.assertEqual(prior, self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml"))
                for path, blob in blobs.items():
                    self.assertEqual(blob, self.git("--git-dir", str(repo), "rev-parse", "main:" + path))
                paths = self.git("--git-dir", str(repo), "ls-tree", "-r", "--name-only", "main")
                self.assertIn(f"/failures/{run_id}-1/6.1.1.8-publication.json", paths)

    def test_unresolved_failed_image_keeps_completed_advisory_prefix_publishable(self):
        result, artifacts = self.push()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.env["FAKE_IMAGE_ID"] = ""
        try:
            result, _ = self.push(name="image-1", artifacts=artifacts)
        finally:
            self.env.pop("FAKE_IMAGE_ID", None)
        self.assertNotEqual(result.returncode, 0)
        rows = [json.loads(line) for line in (artifacts / "image-metadata.jsonl").read_text().splitlines()]
        self.assertIsNone(rows[-1]["sha"])
        bundle = self.prepare(artifacts / "image-metadata.jsonl")
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertEqual([row["name"] for row in manifest["records"]], ["image-0"])
        self.assertEqual([row["name"] for row in manifest["images"]], ["image-0"])
        self.assertEqual([row["name"] for row in manifest["failed_records"]], ["image-1"])
        repo, checkout = self.remote()
        self.publish(bundle, repo)
        paths = self.git("--git-dir", str(repo), "ls-tree", "-r", "--name-only", "main")
        self.assertIn("/image-0/6.1.1.8-publication.json", paths)
        self.assertIn("/image-1/failures/123-1/6.1.1.8-publication.json", paths)

    def test_in_progress_advisory_publication_does_not_replace_current_evidence(self):
        result, artifacts = self.push()
        self.assertEqual(result.returncode, 0, result.stderr)
        good = self.prepare(artifacts / "image-metadata.jsonl")
        repo, checkout = self.remote()
        self.publish(good, repo)
        prior = self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml")
        files = json.loads((good / "manifest.json").read_text())["files"]
        blobs = {item["path"]: self.git("--git-dir", str(repo), "rev-parse", "main:" + item["path"])
                 for item in files}
        result, interrupted = self.push(mode="zero", artifacts=self.root / "interrupted")
        self.assertEqual(result.returncode, 0, result.stderr)
        metadata = interrupted / "image-metadata.jsonl"
        row = json.loads(metadata.read_text())
        self.assertEqual(row["publication"]["state"], "complete")
        row["publication"]["state"] = "in-progress"
        metadata.write_text(json.dumps(row) + "\n")
        self.common[self.common.index("--run-id") + 1] = "124"
        bundle = self.prepare(metadata, "interrupted-bundle")
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertFalse(manifest["records"])
        self.assertFalse(manifest["images"])
        record = manifest["failed_records"][0]
        self.assertEqual(record["publication"]["state"], "in-progress")
        self.assertIn("/failures/124-1/", record["cve"])
        self.publish(bundle, repo)
        self.assertEqual(prior, self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml"))
        for path, blob in blobs.items():
            self.assertEqual(blob, self.git("--git-dir", str(repo), "rev-parse", "main:" + path))
        paths = self.git("--git-dir", str(repo), "ls-tree", "-r", "--name-only", "main")
        self.assertIn("/failures/124-1/6.1.1.8-publication.json", paths)

    def test_unknown_prepared_scan_policy_is_rejected_before_tools(self):
        result, artifacts = self.push(policy="unexpected")
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads((artifacts / "publication/image-0.json").read_text())
        self.assertEqual(receipt["critical_failure"], "unknown-scan-policy")
        self.assertFalse((self.root / "tools.jsonl").exists())

    def test_critical_push_failure_keeps_partial_receipt_and_never_moves_alias(self):
        failed = "docker.io/noiro/image-0:6.1.1.8.42.111226.123"
        result, artifacts = self.push(failure=failed)
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads((artifacts / "publication/image-0.json").read_text())
        self.assertEqual(receipt["state"], "partial")
        self.assertEqual(receipt["critical_failure"], "image-publication-failed")
        self.assertTrue(any(item["state"] == "error" for item in receipt["attempts"]))
        log = [json.loads(line) for line in (self.root / "tools.jsonl").read_text().splitlines()]
        pushes = [item["args"][-1] for item in log if item["args"][0] == "push"]
        self.assertFalse(any(reference.endswith(".z") for reference in pushes))
        bundle = self.prepare(artifacts / "image-metadata.jsonl")
        manifest = json.loads((bundle / "manifest.json").read_text())
        self.assertFalse(manifest["records"])
        record = manifest["failed_records"][0]
        self.assertEqual(record["publication"]["state"], "partial")
        self.assertFalse(record["docker"])
        self.assertTrue(record["quay"])
        repo, checkout = self.remote()
        self.publish(bundle, repo)

    def test_all_immutable_destinations_verify_before_alias_pushes(self):
        result, artifacts = self.push()
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((artifacts / "publication/image-0.json").read_text())
        attempts = receipt["attempts"]
        aliases = [index for index, item in enumerate(attempts) if item["phase"] == "push" and item["reference"].endswith(".z")]
        immutable = [index for index, item in enumerate(attempts) if item["phase"] == "verify-image-id" and not item["reference"].endswith(".z")]
        self.assertLess(max(immutable), min(aliases))
        self.assertEqual([attempts[index]["reference"] for index in aliases], [
            "quay.io/noiro/image-0:6.1.1.8.42.z",
            "docker.io/noiro/image-0:6.1.1.8.42.z",
            "quay.io/noirolabs/image-0:6.1.1.8.42.z",
        ])
        self.assertTrue(all(item["image_id"] == receipt["image_id"] for item in receipt["references"]))

    def test_replica_alias_push_or_verification_failure_does_not_advance_downstream_alias(self):
        cases = ((registry, operation) for registry in ("quay.io/noiro", "docker.io/noiro")
                 for operation in ("push", "verify"))
        for index, (registry, operation) in enumerate(cases):
            name = f"image-{index}"
            reference = f"{registry}/{name}:6.1.1.8.42.z"
            with self.subTest(registry=registry, operation=operation):
                if operation == "verify":
                    self.env["MISMATCH_IMAGE_ID_REF"] = reference
                try:
                    result, artifacts = self.push(name=name, failure=reference if operation == "push" else None)
                finally:
                    self.env.pop("MISMATCH_IMAGE_ID_REF", None)
                self.assertNotEqual(result.returncode, 0)
                receipt = json.loads((artifacts / f"publication/{name}.json").read_text())
                self.assertEqual(receipt["state"], "partial")
                self.assertEqual(receipt["critical_failure"], "image-publication-failed")
                downstream = f"quay.io/noirolabs/{name}:6.1.1.8.42.z"
                self.assertFalse(any(item["phase"] == "push" and item["reference"] == downstream
                                     for item in receipt["attempts"]))

    def test_same_run_dated_manifests_are_reused_and_changed_build_is_rejected(self):
        registry = self.root / "registry.json"
        result, first = self.push(registry=registry)
        self.assertEqual(result.returncode, 0, result.stderr)
        original = registry.read_text()
        result, retry = self.push(artifacts=self.root / "retry", registry=registry)
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((retry / "publication/image-0.json").read_text())
        self.assertFalse(any(item["phase"] == "push" for item in receipt["attempts"]))
        self.assertEqual(registry.read_text(), original)
        with patch.dict(self.env, {"FAKE_IMAGE_ID": "d" * 64, "FAKE_REMOTE_IMAGE_ID": "e" * 64}):
            result, changed = self.push(artifacts=self.root / "changed", registry=registry)
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads((changed / "publication/image-0.json").read_text())
        self.assertFalse(any(item["phase"] == "push" for item in receipt["attempts"]))
        self.assertEqual(registry.read_text(), original)

    def test_stale_run_or_missing_approved_proof_never_writes_registry(self):
        for name, guard_error, failure in (
            ("image-0", ValueError("stale run"), "stale-or-unverified-release-run"),
            ("opflex", None, "approved-build-input-not-proven"),
            ("aci-containers-host", None, "approved-build-input-not-proven"),
        ):
            with self.subTest(image=name):
                result, artifacts = self.push(name=name, guard_error=guard_error)
                self.assertNotEqual(result.returncode, 0)
                receipt = json.loads((artifacts / f"publication/{name}.json").read_text())
                self.assertEqual(receipt["critical_failure"], failure)
                self.assertFalse(any(item["phase"] == "push" for item in receipt["attempts"]))
                self.assertFalse((artifacts / "registry.json").exists())

    def test_registry_tag_must_resolve_to_the_digest_acknowledged_by_the_push(self):
        self.env["MOCK_PUSH_ACK_DIGEST"] = "sha256:" + "a" * 64
        result, artifacts = self.push()
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads((artifacts / "publication/image-0.json").read_text())
        self.assertFalse(receipt["references"])
        self.assertEqual(len([item for item in receipt["attempts"] if item["phase"] == "push"]), 1)
        self.assertFalse(any(item["reference"].endswith(".z") for item in receipt["attempts"]))

    def test_retry_does_not_promote_an_existing_dated_index(self):
        registry = self.root / "registry.json"
        result, _ = self.push(registry=registry)
        self.assertEqual(result.returncode, 0, result.stderr)
        original = registry.read_text()
        self.env["MOCK_MANIFEST_INDEX_REF"] = "quay.io/noiro/image-0:6.1.1.8.42.111226.123"
        result, artifacts = self.push(artifacts=self.root / "retry-index", registry=registry)
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads((artifacts / "publication/image-0.json").read_text())
        self.assertFalse(any(item["phase"] == "push" for item in receipt["attempts"]))
        self.assertEqual(registry.read_text(), original)

    def test_newer_run_stops_alias_write_after_dated_content_was_retained(self):
        # Initial check, then the three dated-push checks, then the plain alias.
        checks = [None, None, None, None, ValueError("newer exact-tag run")]
        result, artifacts = self.push(guard_error=checks)
        self.assertNotEqual(result.returncode, 0)
        receipt = json.loads((artifacts / "publication/image-0.json").read_text())
        self.assertEqual(receipt["critical_failure"], "stale-or-unverified-release-run")
        self.assertEqual(receipt["state"], "partial")
        references = json.loads((artifacts / "registry.json").read_text())
        self.assertEqual(len(references), 3)
        self.assertTrue(all(item.endswith(".111226.123") for item in references))

    def test_run_guard_matches_exact_tag_run_and_rejects_same_tag_from_newer_run(self):
        tag, raw_tag, source = "6.1.1.8", "a" * 40, "b" * 40
        repository, workflow = "test-org/repository", "images.yml"
        env = {"GHA_TRIGGER_TAG": tag, "CI_EXPECTED_TAG_OBJECT": raw_tag, "TRAVIS_COMMIT": source,
               "GITHUB_REPOSITORY": repository, "CI_IMAGE_WORKFLOW": workflow,
               "GITHUB_RUN_ID": "123", "GITHUB_RUN_ATTEMPT": "2", "GITHUB_TOKEN": "fixture-token"}
        refs = f"{raw_tag}\trefs/tags/{tag}\n{source}\trefs/tags/{tag}^{{}}\n"
        run = {"id": 123, "run_attempt": 2, "event": "push", "head_branch": tag,
               "head_sha": source, "head_repository": {"full_name": repository},
               "path": ".github/workflows/" + workflow}
        response = MagicMock()
        with patch.dict(os.environ, env, clear=True), \
             patch.object(image_publication.subprocess, "run", return_value=Mock(stdout=refs)) as git, \
             patch.object(image_publication, "urlopen", return_value=response) as api, \
             patch.object(image_publication.json, "load", return_value={"workflow_runs": [run]}):
            guard = image_publication.PublicationGuard()
            guard.check()
            self.assertIn("event=push&branch=6.1.1.8&per_page=1", api.call_args.args[0].full_url)
            self.assertNotIn("GITHUB_TOKEN", git.call_args.kwargs["env"])
            run["id"] = 124
            with self.assertRaisesRegex(ValueError, "not the latest"):
                guard.check()
            git.return_value.stdout = refs.replace(raw_tag, "c" * 40)
            with self.assertRaisesRegex(ValueError, "no longer matches"):
                guard.check()

    def test_opflex_build_preserves_noirolabs_alias_without_other_registries(self):
        artifacts = self.root / "push-ok-opflex-build"
        digest = "sha256:" + "a" * 64
        reference = "quay.io/noirolabs/opflex-build-base@" + digest
        (artifacts / "base-provenance").mkdir(parents=True)
        (artifacts / "base-provenance/opflex-build.json").write_text(json.dumps({
            "reference": reference, "digest": digest, "image_id": "sha256:" + "e" * 64,
            "state": "ok", "captured_before_build": True}))
        (artifacts / "opflex-build-base-input.txt").write_text(
            f"opflex_build_base_ref={reference}\nopflex_build_base_digest={digest}\n")
        self.env["EXPECTED_OPFLEX_BASE_DIGEST"] = digest
        result, artifacts = self.push(name="opflex-build")
        self.assertEqual(result.returncode, 0, result.stderr)
        receipt = json.loads((artifacts / "publication/opflex-build.json").read_text())
        pushes = [item["reference"] for item in receipt["attempts"] if item["phase"] == "push"]
        self.assertTrue(pushes[-1].endswith(".z"))
        self.assertTrue(all(reference.startswith("quay.io/noirolabs/") for reference in pushes))
        self.assertEqual(receipt["state"], "complete")

    def test_prebuild_capture_records_actual_host_minimal_base(self):
        dockerfile = self.root / "Dockerfile-host"
        dockerfile.write_text("FROM registry.access.redhat.com/ubi9/ubi-minimal:latest as base\nFROM base as with-ovscni\n")
        output = self.root / "base.json"
        self.command([sys.executable, str(ROOT / "travis/scan_result.py"), "capture-base",
                      "--dockerfile", str(dockerfile), "--output", str(output)])
        captured = json.loads(output.read_text())
        self.assertEqual(captured["state"], "ok")
        self.assertTrue(captured["captured_before_build"])
        self.assertEqual(captured["reference"], "registry.access.redhat.com/ubi9/ubi-minimal:latest")

    def test_fresh_arg_base_is_pulled_once_and_default_fatal_can_publish(self):
        artifacts = self.root / "push-ok-image-0"
        dockerfile = self.root / "Dockerfile-host"
        reference = "registry.access.redhat.com/ubi9/ubi-minimal:latest"
        dockerfile.write_text("ARG UBI=" + reference + "\nFROM ${UBI} as base\n")
        pulled = self.root / "pulled.json"
        env = dict(self.env, REQUIRE_PULL_REF=reference, PULLED_REFS_FILE=str(pulled))
        for image in ("image-0", "image-1"):
            self.command([sys.executable, str(ROOT / "travis/scan_result.py"), "capture-base",
                          "--dockerfile", str(dockerfile), "--output", str(artifacts / "base-provenance" / (image + ".json")),
                          "--pull-once-file", str(artifacts / "base-provenance/.pulled.json")], env=env)
        self.assertEqual(json.loads(pulled.read_text()), [reference])
        result, artifacts = self.push(policy=None)
        self.assertEqual(result.returncode, 0, result.stderr)
        metadata = json.loads((artifacts / "image-metadata.jsonl").read_text())
        self.assertEqual(metadata["scan"]["base"]["state"], "ok")
        self.assertEqual(metadata["publication"]["state"], "complete")

    def test_explicit_immutable_opflex_build_arg_and_expected_digest_match(self):
        digest = "sha256:" + "a" * 64
        reference = "quay.io/noirolabs/opflex-build-base@" + digest
        dockerfile = self.root / "Dockerfile-opflex-build"
        dockerfile.write_text("ARG DOCKER_TAG\nARG DOCKER_HUB_ID=quay.io/noirolabs\nARG OPFLEX_BUILD_BASE_IMAGE\nFROM ${OPFLEX_BUILD_BASE_IMAGE}\n")
        output = self.root / "opflex-build.json"
        self.command([sys.executable, str(ROOT / "travis/scan_result.py"), "capture-base", "--dockerfile", str(dockerfile),
                      "--build-arg", "DOCKER_TAG=6.1.1.8.42", "--build-arg", "OPFLEX_BUILD_BASE_IMAGE=" + reference,
                      "--pull", "--expected-digest", digest, "--output", str(output)])
        captured = json.loads(output.read_text())
        self.assertEqual(captured["reference"], reference)
        self.assertEqual(captured["digest"], digest)
        self.assertTrue(captured["captured_before_build"])

    def test_mmr_opflex_tag_selects_only_valid_build_phases(self):
        builder = self.root / "docker/travis/build-opflex-travis.sh"
        builder.parent.mkdir(parents=True)
        builder.write_text('#!/bin/bash\nprintf "fixture builder: %s\\n" "$GHA_OPFLEX_BUILD_PHASE"\nexit 77\n')
        builder.chmod(0o755)
        self.git("init", ".", cwd=self.root)
        self.git("commit", "--allow-empty", "-m", "OpFlex fixture", cwd=self.root)
        globals_file = ROOT / "travis/globals.sh"
        release = re.search(r'^RELEASE_TAG="([^"]+)"', globals_file.read_text(), re.M).group(1)
        base_tag = release + "-opflex-build-base"
        cases = (
            ("base", release, 77),
            ("base", base_tag, 77),
            ("runtime", release, 77),
            ("runtime", base_tag, 1),
            ("base", release + "rc1", 1),
        )
        for phase, tag, expected in cases:
            with self.subTest(phase=phase, tag=tag):
                env = dict(self.env, GITHUB_ACTIONS="true", GHA_DATE_TAG="111226",
                           GHA_OPFLEX_BUILD_PHASE=phase, GHA_TRIGGER_TAG=tag, TRAVIS_TAG=release,
                           GITHUB_REPOSITORY="noironetworks/opflex", GITHUB_REF="refs/tags/" + tag,
                           UPSTREAM_ID="42", TRAVIS_BUILD_NUMBER="123", CI_ARTIFACT_DIR=str(self.root),
                           CI_EVIDENCE_MODE="", EXPECTED_OPFLEX_BASE_DIGEST="sha256:" + "a" * 64)
                result = self.command(["/bin/bash", str(ROOT / "travis/build-push-opflex-images.sh")],
                                      cwd=self.root, env=env, check=False)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected == 77:
                    self.assertIn("fixture builder: " + phase, result.stdout)
                else:
                    self.assertIn("Tag does not select the requested OpFlex build phase", result.stderr)

    def test_actual_opflex_producer_emits_bound_child_build_input(self):
        artifacts = self.root / "push-ok-opflex"
        digest = "sha256:" + "a" * 64
        reference = "quay.io/noirolabs/opflex-build-base@" + digest
        dockerfile = self.root / "Dockerfile-opflex-build"
        dockerfile.write_text("ARG OPFLEX_BUILD_BASE_IMAGE\nFROM ${OPFLEX_BUILD_BASE_IMAGE}\n")
        self.command([sys.executable, str(ROOT / "travis/scan_result.py"), "capture-base", "--dockerfile", str(dockerfile),
                      "--build-arg", "OPFLEX_BUILD_BASE_IMAGE=" + reference, "--pull", "--expected-digest", digest,
                      "--output", str(artifacts / "base-provenance/opflex-build.json")])
        # Fixture of the child builder's already-verified pre-build output.
        (artifacts / "opflex-build-base-input.txt").write_text(
            "opflex_build_base_ref=" + reference + "\nopflex_build_base_digest=" + digest + "\n")
        self.env["EXPECTED_OPFLEX_BASE_DIGEST"] = digest
        result, artifacts = self.push(name="opflex")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.common[self.common.index("--source-repository") + 1] = "noironetworks/opflex"
        metadata = artifacts / "image-metadata.jsonl"
        bundle = self.root / "verified-proof"
        self.cli("prepare-images", "--metadata", metadata, "--bundle", bundle,
                 "--expected-build-base-digest", digest, *self.common)
        manifest = json.loads((bundle / "manifest.json").read_text())
        proof = manifest["build_inputs"][0]
        self.assertEqual((proof["reference"], proof["digest"]), (reference, digest))
        self.assertTrue(proof["immutable"])
        self.assertTrue(proof["captured_before_build"])
        self.assertTrue(any(item["path"].endswith("-build-input.txt") for item in manifest["files"]))
        row = json.loads(metadata.read_text())
        row["publication"]["references"].pop()  # The expected noirolabs alias was never verified.
        metadata.write_text(json.dumps(row))
        result = self.cli("prepare-images", "--metadata", metadata, "--bundle", self.root / "bad-proof",
                          "--expected-build-base-digest", digest, *self.common, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("lacks matching dated and rolling manifests", result.stderr)

    def test_failed_current_scan_retains_success_and_refresh_in_distinct_fields(self):
        result, first = self.push()
        self.assertEqual(result.returncode, 0, result.stderr)
        bundle = self.prepare(first / "image-metadata.jsonl")
        repo, checkout = self.remote()
        self.publish(bundle, repo)
        self.git("pull", "--ff-only", cwd=checkout)
        status_path = checkout / "docs/release_artifacts/releases.yaml"
        status = yaml.safe_load(status_path.read_text())
        record = status["releases"][-1]["release_streams"][0]["container_images"][0]
        record["custom-maintainer-field"] = "retain"
        record["scan"]["refresh"] = {"image": {"state": "queued", "reason": "scheduled-refresh"}}
        status_path.write_text(yaml.safe_dump(status))
        self.git("add", ".", cwd=checkout)
        self.git("commit", "-m", "independent refresh writer", cwd=checkout)
        self.git("push", "origin", "main", cwd=checkout)
        result, failed = self.push(mode="malformed")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.common[self.common.index("--run-id") + 1] = "124"
        second = self.prepare(failed / "image-metadata.jsonl", "second-bundle")
        self.publish(second, repo)
        data = yaml.safe_load(self.git("--git-dir", str(repo), "show", "main:docs/release_artifacts/releases.yaml"))
        current = data["releases"][-1]["release_streams"][0]["container_images"][0]
        self.assertEqual(current["custom-maintainer-field"], "retain")
        self.assertEqual(current["scan"]["refresh"]["image"]["state"], "queued")
        scan = current["scan"]["build"]["image"]
        self.assertEqual(scan["state"], "error")
        self.assertNotIn("counts", scan)
        self.assertNotIn("severity", current)
        self.assertEqual(scan["last_success"]["counts"]["H"], 1)
        self.assertIn("/scans/123-1/", scan["last_success"]["report"])
        self.assertIn("/scans/124-1/", scan["report"])
        original = self.git("--git-dir", str(repo), "show", "main:docs/" + scan["last_success"]["report"])
        self.assertIn('"state": "ok"', original)


if __name__ == "__main__":
    unittest.main()
