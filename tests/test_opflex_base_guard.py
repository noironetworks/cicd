"""Exercise MMR OpFlex base ownership with synthetic GitHub and registry state."""
from contextlib import contextmanager
import io
import json
import os
import subprocess
import sys
import unittest
from unittest.mock import Mock, patch
from urllib.error import HTTPError
from urllib.parse import parse_qs, urlsplit

import test_scan_result as scan_fixture

image_publication = scan_fixture.image_publication


class OpFlexBaseGuard(unittest.TestCase):
    setUp = scan_fixture.ScanCLI.setUp
    push = scan_fixture.ScanCLI.push

    def configure(self, *, standalone=False):
        release = "6.1.1.8"
        base_only = release + "-opflex-build-base"
        self.tag, self.sibling = (base_only, release) if standalone else (release, base_only)
        self.repo = "fixture-owner/opflex"
        self.refs = {release: ("a" * 40, "b" * 40), base_only: ("c" * 40, "d" * 40)}
        self.env.update(GITHUB_REPOSITORY=self.repo, CI_IMAGE_WORKFLOW="opflex-images.yml",
                        GHA_TRIGGER_TAG=self.tag, TRAVIS_COMMIT=self.refs[self.tag][1],
                        CI_EXPECTED_TAG_OBJECT=self.refs[self.tag][0],
                        GITHUB_RUN_ID="123", GITHUB_RUN_NUMBER="10", GITHUB_RUN_ATTEMPT="5")
        self.current_run = self.run_record(self.tag, 123, 10, attempt=5)
        self.other_run = self.run_record(self.sibling, 122, 9)
        self.runs = {self.tag: [self.current_run], self.sibling: [self.other_run]}
        self.counts = {}

    def run_record(self, tag, run_id, number, *, attempt=1):
        return {"id": run_id, "run_number": number, "run_attempt": attempt, "workflow_id": 7,
                "event": "push", "head_branch": tag, "head_sha": self.refs[tag][1],
                "head_repository": {"full_name": self.repo}, "path": ".github/workflows/opflex-images.yml"}

    @contextmanager
    def fake_control_plane(self):
        real_run = subprocess.run

        def git_or_fixture(argv, **kwargs):
            if argv[:2] != ["git", "ls-remote"]:
                return real_run(argv, **kwargs)
            self.assertNotIn("GITHUB_TOKEN", kwargs["env"])
            rows = []
            for tag, (raw, peeled) in self.refs.items():
                ref = "refs/tags/" + tag
                if ref in argv and raw:
                    rows.append(f"{raw}\t{ref}")
                if ref + "^{}" in argv and peeled:
                    rows.append(f"{peeled}\t{ref}^{{}}")
            return Mock(stdout="\n".join(rows))

        def api(request, **kwargs):
            query = parse_qs(urlsplit(request.full_url).query)
            self.assertEqual(query["event"], ["push"])
            tag, = query["branch"]
            rows = self.runs[tag]
            if callable(rows):
                rows = rows()
            return io.StringIO(json.dumps({"workflow_runs": rows, "total_count": self.counts.get(tag, len(rows))}))

        with patch.dict(os.environ, self.env, clear=True), \
             patch.object(image_publication.subprocess, "run", side_effect=git_or_fixture), \
             patch.object(image_publication, "urlopen", side_effect=api) as api_mock:
            yield api_mock

    def test_newest_run_owns_both_forms_regardless_of_attempt_or_status(self):
        for standalone in (False, True):
            with self.subTest(standalone=standalone):
                self.configure(standalone=standalone)
                self.runs[self.tag].insert(0, self.run_record(self.tag, 121, 8))
                with self.fake_control_plane() as api:
                    guard = image_publication.PublicationGuard(opflex_base=True)
                    guard.check()
                    self.assertTrue(all("per_page=100" in call.args[0].full_url for call in api.call_args_list))
                    self.runs[self.sibling].append(dict(self.other_run, id=124, run_number=11))
                    newer = self.runs[self.sibling][-1]
                    for status, conclusion in (("queued", None), ("completed", "failure"), ("completed", "cancelled")):
                        with self.subTest(status=status, conclusion=conclusion):
                            newer.update(status=status, conclusion=conclusion)
                            with self.assertRaisesRegex(ValueError, "newer OpFlex base run"):
                                guard.check()
                    # Deleting the sibling ref does not make its newer run disappear.
                    del self.refs[self.sibling]
                    with self.assertRaisesRegex(ValueError, "newer OpFlex base run"):
                        guard.check()

    def test_incomplete_or_invalid_ownership_fails_closed(self):
        for problem in ("missing-index", "missing-sibling-peel", "different-sibling-head", "wrong-workflow",
                        "invalid-number", "duplicate-number", "equal-number", "truncation", "api-error",
                        "current-tag-changed", "current-number-changed"):
            with self.subTest(problem=problem):
                self.configure()
                if problem == "missing-index":
                    self.runs[self.sibling] = []
                elif problem == "missing-sibling-peel":
                    self.refs[self.sibling] = ("c" * 40, None)
                elif problem == "different-sibling-head":
                    self.refs[self.sibling] = ("c" * 40, "e" * 40)
                elif problem == "wrong-workflow":
                    self.other_run["workflow_id"] = 8
                elif problem == "invalid-number":
                    self.other_run["run_number"] = True
                elif problem == "duplicate-number":
                    self.runs[self.sibling].append(dict(self.other_run, id=121))
                elif problem == "equal-number":
                    self.other_run["run_number"] = 10
                elif problem == "truncation":
                    self.counts[self.sibling] = 2
                elif problem == "api-error":
                    self.runs[self.sibling] = Mock(side_effect=HTTPError(
                        "https://api.github.com/", 403, "Forbidden", None, None))
                elif problem == "current-tag-changed":
                    self.refs[self.tag] = ("c" * 40, "b" * 40)
                else:
                    self.current_run["run_number"] = 11
                with self.fake_control_plane():
                    expected_error = HTTPError if problem == "api-error" else ValueError
                    with self.assertRaises(expected_error):
                        image_publication.PublicationGuard(opflex_base=True).check()

    def test_check_current_requires_explicit_base_scope(self):
        self.configure()
        self.runs[self.sibling] = []
        with self.fake_control_plane() as api, patch.object(sys, "argv", ["image_publication.py", "check-current"]):
            image_publication.main()
            self.assertEqual(api.call_count, 1)
            self.assertIn("per_page=1", api.call_args.args[0].full_url)
            with patch.object(sys, "argv", ["image_publication.py", "check-current", "--opflex-base"]):
                with self.assertRaisesRegex(SystemExit, "could not be verified"):
                    image_publication.main()
                del self.refs[self.sibling]
                image_publication.main()
                self.runs[self.sibling] = [dict(self.other_run, id=124, run_number=11)]
                with self.assertRaisesRegex(SystemExit, "newer OpFlex base run"):
                    image_publication.main()

    def test_other_images_do_not_consult_sibling_run_history(self):
        self.configure()
        del self.runs[self.sibling]
        with self.fake_control_plane() as api:
            result, _ = self.push(real_guard=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(api.called)
        self.assertTrue(all("per_page=1" in call.args[0].full_url for call in api.call_args_list))

    def test_newer_sibling_after_dated_pushes_leaves_aliases_untouched(self):
        self.configure()
        retained = self.root / "registry.json"
        newer = dict(self.other_run, id=124, run_number=11, status="queued")
        self.runs[self.sibling] = Mock(side_effect=[[self.other_run]] * 4 + [[newer]])
        with self.fake_control_plane():
            result, artifacts = self.push(name="opflex-build-base", registry=retained, real_guard=True)
            self.assertNotEqual(result.returncode, 0, result.stderr)
            receipt = json.loads((artifacts / "publication/opflex-build-base.json").read_text())
            self.assertEqual(receipt["critical_failure"], "stale-or-unverified-release-run")
            self.assertEqual(receipt["state"], "partial")
            references = json.loads(retained.read_text())
            self.assertEqual(len(references), 3)
            self.assertTrue(all(ref.endswith(".111226.10") for ref in references))

    def test_superseded_retry_cannot_replace_preexisting_aliases(self):
        for standalone in (False, True):
            with self.subTest(newer_standalone=standalone):
                case = self.root / ("standalone-newer" if standalone else "numeric-newer")
                case.mkdir()
                registry = case / "registry.json"
                self.configure(standalone=standalone)
                self.env.update(GITHUB_RUN_ID="124", GITHUB_RUN_NUMBER="11", GITHUB_RUN_ATTEMPT="1")
                self.current_run.update(id=124, run_number=11, run_attempt=1)
                self.other_run.update(id=123, run_number=10, run_attempt=5)
                with self.fake_control_plane():
                    result, _ = self.push(name="opflex-build-base", registry=registry, real_guard=True,
                                          artifacts=case / "newer")
                self.assertEqual(result.returncode, 0, result.stderr)
                original = registry.read_bytes()
                references = json.loads(original)
                self.assertEqual(len([ref for ref in references if ref.endswith(".111226.11")]), 3)
                self.assertEqual(len([ref for ref in references if ref.endswith(".z")]), 3)

                self.configure(standalone=not standalone)
                self.other_run.update(id=124, run_number=11)
                tools = self.root / "tools.jsonl"
                before = len(tools.read_text().splitlines())
                with self.fake_control_plane():
                    result, artifacts = self.push(name="opflex-build-base", registry=registry, real_guard=True,
                                                  artifacts=case / "superseded")
                self.assertNotEqual(result.returncode, 0, result.stderr)
                self.assertIn("a newer OpFlex base run owns the release aliases", result.stderr)
                self.assertEqual(registry.read_bytes(), original)
                receipt = json.loads((artifacts / "publication/opflex-build-base.json").read_text())
                self.assertFalse(any(item["phase"] == "push" for item in receipt["attempts"]))
                commands = [json.loads(line)["args"] for line in tools.read_text().splitlines()[before:]]
                self.assertFalse(any(args[:1] == ["push"] or args[:3] == ["buildx", "imagetools", "create"]
                                     for args in commands))


if __name__ == "__main__":
    unittest.main()
