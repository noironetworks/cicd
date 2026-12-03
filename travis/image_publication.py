#!/usr/bin/env python3
"""Publish GHA images with durable per-attempt receipts and aliases last."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from image_identity import DIGEST, manifest_digest, registry_manifest_args, repository_of
from scan_result import collect, environment, stamp

ACI_IMAGES = {"aci-containers-host", "aci-containers-host-ovscni", "aci-containers-controller", "cnideploy",
              "aci-containers-operator", "openvswitch", "aci-containers-webhook", "aci-containers-certmanager"}


def write(path, value):
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(json.dumps(value, indent=2, sort_keys=True) + "\n")
    temporary.replace(path)


class SupersededOpFlexBaseRun(ValueError):
    """The other trigger started a newer OpFlex base publication run."""


class PublicationGuard:
    """A queued or retried job must still own the current source tag and run."""

    def __init__(self, *, opflex_base=False):
        self.opflex_base = opflex_base
        self.repository = os.environ.get("GITHUB_REPOSITORY", "")
        self.workflow = os.environ.get("CI_IMAGE_WORKFLOW", "")
        self.tag = os.environ.get("GHA_TRIGGER_TAG", "")
        self.tag_object = os.environ.get("CI_EXPECTED_TAG_OBJECT", "")
        self.source = os.environ.get("TRAVIS_COMMIT", "")
        self.run_id = os.environ.get("GITHUB_RUN_ID", "")
        self.attempt = os.environ.get("GITHUB_RUN_ATTEMPT", "")
        self.run_number = os.environ.get("GITHUB_RUN_NUMBER", "")
        self.token = os.environ.get("GITHUB_TOKEN", "")
        if (not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", self.repository)
                or not re.fullmatch(r"[A-Za-z0-9_.-]+\.ya?ml", self.workflow)
                or not re.fullmatch(r"[0-9]+(?:\.[0-9]+){3}(?:-opflex-build-base)?", self.tag)
                or not all(re.fullmatch(r"[0-9a-f]{40}", sha) for sha in (self.tag_object, self.source))
                or not all(re.fullmatch(r"[1-9][0-9]*", number) for number in (self.run_id, self.attempt))):
            raise ValueError("missing or invalid image publication source/run identity")

    def matches_workflow(self, run, tag):
        return (run.get("event") == "push" and run.get("head_branch") == tag
                and (run.get("head_repository") or {}).get("full_name") == self.repository
                and str(run.get("path", "")).split("@", 1)[0] == ".github/workflows/" + self.workflow)

    def latest_run(self, tag):
        limit = 100 if self.opflex_base else 1
        query = urlencode({"event": "push", "branch": tag, "per_page": limit})
        url = f"https://api.github.com/repos/{self.repository}/actions/workflows/{self.workflow}/runs?{query}"
        headers = {"Accept": "application/vnd.github+json", "User-Agent": "noiro-image-publication"}
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        with urlopen(Request(url, headers=headers), timeout=20) as response:
            payload = json.load(response)
        runs = payload["workflow_runs"]
        if not self.opflex_base:
            return runs[0] if runs else None
        if (not isinstance(runs, list) or type(payload["total_count"]) is not int
                or len(runs) != payload["total_count"] or len(runs) > limit):
            raise ValueError("OpFlex base run history is incomplete")
        numbers = set()
        for run in runs:
            if (not self.matches_workflow(run, tag)
                    or not re.fullmatch(r"[0-9a-f]{40}", run.get("head_sha", ""))
                    or any(type(run.get(field)) is not int or run[field] < 1
                           for field in ("id", "workflow_id", "run_number", "run_attempt"))
                    or run["run_number"] in numbers):
                raise ValueError("OpFlex base run history contains an invalid workflow run")
            numbers.add(run["run_number"])
        return max(runs, key=lambda run: run["run_number"], default=None)

    def check(self):
        ref = "refs/tags/" + self.tag
        peeled = ref + "^{}"
        requested = [ref, peeled]
        sibling = None
        if self.opflex_base:
            if (not self.repository.endswith("/opflex") or self.workflow != "opflex-images.yml"
                    or not re.fullmatch(r"[1-9][0-9]*", self.run_number)):
                raise ValueError("missing or invalid OpFlex base workflow identity")
            suffix = "-opflex-build-base"
            sibling = self.tag.removesuffix(suffix) if self.tag.endswith(suffix) else self.tag + suffix
            sibling_ref = "refs/tags/" + sibling
            sibling_peeled = sibling_ref + "^{}"
            requested.extend((sibling_ref, sibling_peeled))
        env = {key: value for key, value in environment().items() if not key.startswith("GIT_")}
        env.update(GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_TERMINAL_PROMPT="0")
        remote = subprocess.run(["git", "ls-remote", "--exit-code", "https://github.com/" + self.repository + ".git", *requested],
                                env=env, check=True, text=True, capture_output=True, timeout=20)
        refs = {name: sha for sha, name in (line.split() for line in remote.stdout.splitlines())}
        if refs.get(ref) != self.tag_object or refs.get(peeled) != self.source:
            raise ValueError("current release tag no longer matches this build")
        latest = self.latest_run(self.tag)
        if (not latest or str(latest.get("id")) != self.run_id or str(latest.get("run_attempt")) != self.attempt
                or latest.get("head_sha") != self.source or not self.matches_workflow(latest, self.tag)):
            raise ValueError("this is not the latest GitHub Actions run for the release tag")
        if sibling is None:
            return
        if latest["run_number"] != int(self.run_number):
            raise ValueError("current OpFlex base run number differs from GitHub")
        other = self.latest_run(sibling)
        if sibling_ref in refs or sibling_peeled in refs:
            if not refs.get(sibling_ref) or not other or other["head_sha"] != refs.get(sibling_peeled):
                raise ValueError("current sibling OpFlex base tag has no verified workflow run")
        if other:
            if other["workflow_id"] != latest["workflow_id"] or other["run_number"] == latest["run_number"]:
                raise ValueError("sibling OpFlex base run has an inconsistent workflow identity")
            if other["run_number"] > latest["run_number"]:
                raise SupersededOpFlexBaseRun("a newer OpFlex base run owns the release aliases")


def approved_build_input(directory, image):
    if image not in ("opflex", "opflex-build") and image not in ACI_IMAGES:
        return None
    expected = os.environ.get("EXPECTED_OPFLEX_BASE_DIGEST", "")
    if not DIGEST.fullmatch(expected):
        raise ValueError("approved OpFlex build-base digest is required")
    reference = "quay.io/noirolabs/opflex-build-base@" + expected
    provenance = "opflex-build.json" if image in ("opflex", "opflex-build") else "aci-iptables-base.json"
    captured = json.loads((directory / "base-provenance" / provenance).read_text())
    if (captured.get("state") != "ok" or captured.get("captured_before_build") is not True
            or captured.get("reference") != reference or captured.get("digest") != expected
            or not DIGEST.fullmatch(captured.get("image_id", ""))):
        raise ValueError("pre-build capture does not prove the approved OpFlex build base")
    if image in ("opflex", "opflex-build"):
        handoff = (directory / "opflex-build-base-input.txt").read_text().splitlines()
        required = {"opflex_build_base_ref=" + reference, "opflex_build_base_digest=" + expected}
        if len(handoff) != len(required) or set(handoff) != required:
            raise ValueError("OpFlex child used a different base than the approved digest")
    elif captured.get("role") != "opflex-build-base" or captured.get("immutable") is not True:
        raise ValueError("ACI captured build-input provenance is incomplete")
    return {"role": "opflex-build-base", "reference": reference, "digest": expected, "image_id": captured["image_id"],
            "captured_before_build": True, "immutable": True}


def publish(args):
    directory = Path(args.artifacts)
    policy = os.environ.get("CI_SCAN_POLICY", "fatal")
    if policy not in ("fatal", "advisory"):
        write(directory / "publication" / (args.image + ".json"), {
            "schema_version": 1, "image": args.image, "state": "failed", "attempts": [],
            "critical_failure": "unknown-scan-policy", "scan_policy": policy, "finished_at": stamp()})
        return 1
    report_dir = directory / "reports" / args.image
    base = directory / "base-provenance" / (args.image + ".json")
    scan_data = collect(args.registry + "/" + args.image + ":" + args.tag,
                        base if base.exists() else None, report_dir,
                        lock=os.environ.get("SCAN_TOOL_LOCK"), timeout=float(os.environ.get("SCAN_TIMEOUT_SECONDS", "600")))
    build_inputs, build_input_error = [], None
    receipt = {"schema_version": 1, "image": args.image, "image_id": scan_data.get("image_id"),
               "state": "in-progress", "attempts": [], "references": [], "alias_policy": "aliases-last",
               "started_at": stamp(), "critical_failure": None, "scan_policy": policy}
    receipt_path = directory / "publication" / (args.image + ".json")
    write(receipt_path, receipt)
    built = f"{args.registry}/{args.image}:{args.tag}"
    expected_id = scan_data.get("image_id")
    other_tags = list(dict.fromkeys(tag for tag in re.split(r"[, ]+", args.other_tags) if tag and tag != args.z_tag))

    def command(argv, phase, reference, config=None, allow_absent=False):
        item = {"phase": phase, "reference": reference, "command": argv[:2], "state": "started", "started_at": stamp()}
        receipt["attempts"].append(item)
        write(receipt_path, receipt)
        env = environment()
        if config:
            env["DOCKER_CONFIG"] = config
        try:
            output = subprocess.run(argv, env=env, check=True, text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.PIPE, timeout=args.timeout).stdout
            item.update(state="ok", finished_at=stamp())
            return output
        except subprocess.CalledProcessError as exc:
            message = (exc.stderr or "").strip().lower()
            if allow_absent and re.search(r": (?:not found|manifest unknown|name unknown)$", message):
                item.update(state="absent", finished_at=stamp())
                return None
            item.update(state="error", finished_at=stamp(), reason="command-failed")
            raise RuntimeError("critical Docker publication operation failed") from exc
        except (OSError, subprocess.TimeoutExpired) as exc:
            item.update(state="error", finished_at=stamp(), reason="timeout" if isinstance(exc, subprocess.TimeoutExpired) else "command-failed")
            raise RuntimeError("critical Docker publication operation failed") from exc
        finally:
            write(receipt_path, receipt)

    def inspect_manifest(reference, config, *, allow_absent=False, single_image=False):
        raw = command(registry_manifest_args(reference), "verify-digest", reference, config, allow_absent)
        return manifest_digest(raw, reference, single_image=single_image) if raw is not None else None

    def verify(reference, registry, config, digest, expected_digest=None):
        if expected_digest is not None and digest != expected_digest:
            raise ValueError("published tag differs from the expected immutable manifest")
        immutable = f"{repository_of(reference)}@{digest}"
        command(["docker", "pull", "--platform", "linux/amd64", immutable], "verify-pull", reference, config)
        observed_id = command(["docker", "image", "inspect", "--format", "{{.Id}}", immutable],
                              "verify-image-id", reference, config).strip()
        if observed_id != expected_id:
            receipt["attempts"][-1].update(state="error", reason="published-image-identity-mismatch",
                                            expected_image_id=expected_id, observed_image_id=observed_id,
                                            observed_digest=digest)
            raise ValueError("published manifest refers to a different image ID")
        receipt["references"].append({"registry": registry, "reference": reference,
                                      "tag": reference.rsplit(":", 1)[1], "digest": digest,
                                      "image_id": observed_id, "verified_at": stamp()})
        write(receipt_path, receipt)

    def require_current():
        try:
            guard.check()
        except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError) as exc:
            receipt["critical_failure"] = "stale-or-unverified-release-run"
            if isinstance(exc, SupersededOpFlexBaseRun):
                print(str(exc), file=sys.stderr)
            raise RuntimeError("release tag and current workflow run must be verified before registry writes") from exc

    def prepare_dated(registry, repository, config):
        reference = f"{repository}:{args.dated_tag}"
        command(["docker", "tag", built, reference], "tag", reference, config)
        require_current()
        output = command(["docker", "push", reference], "push", reference, config)
        acknowledged = re.findall(r"(?m)^.+: digest: (sha256:[0-9a-f]{64}) size: [0-9]+\s*$", output)
        if len(acknowledged) != 1:
            raise ValueError("registry push did not report exactly one image manifest digest")
        current = inspect_manifest(reference, config, single_image=True)
        verify(reference, registry, config, current, acknowledged[0])
        return current

    def publish_alias(registry, repository, config, tag, digest):
        reference = f"{repository}:{tag}"
        current = inspect_manifest(reference, config, allow_absent=True)
        if current != digest:
            require_current()
            command(["docker", "buildx", "imagetools", "create", "--prefer-index=false", "--tag", reference,
                     f"{repository}@{digest}"], "push", reference, config)
            current = inspect_manifest(reference, config)
        verify(reference, registry, config, current, digest)

    try:
        if not expected_id or not DIGEST.fullmatch(expected_id):
            raise RuntimeError("unable to resolve built image ID")
        if policy == "fatal" and any(scan_data.get(target, {}).get("state") != "ok" for target in ("image", "base", "sbom", "trivy")):
            receipt["critical_failure"] = "fatal-scan-policy-failed"
            raise RuntimeError("fatal scan policy rejected unavailable/failed evidence")
        try:
            proof = approved_build_input(directory, args.image)
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            build_input_error = "approved-build-input-not-proven"
            receipt["critical_failure"] = build_input_error
            raise RuntimeError("missing or inconsistent approved build input") from exc
        if proof:
            build_inputs.append(proof)
        guard = PublicationGuard(opflex_base=args.image == "opflex-build-base")
        require_current()
        upstream = ("noirolabs", f"{args.registry}/{args.image}", None)
        destinations = [upstream]
        if args.image != "opflex-build":
            destinations.extend([("quay", f"quay.io/noiro/{args.image}", args.quay_config),
                                 ("docker", f"docker.io/noiro/{args.image}", None)])
        digests = {}
        # Preflight every existing dated destination before pushing anything.
        # A retry reuses its verified manifest and cannot replace its bytes.
        for registry, repository, config in destinations:
            reference = f"{repository}:{args.dated_tag}"
            current = inspect_manifest(reference, config, allow_absent=True, single_image=True)
            if current:
                verify(reference, registry, config, current)
                digests[registry] = current
        for destination in destinations:
            if destination[0] not in digests:
                digests[destination[0]] = prepare_dated(*destination)
        for tag in dict.fromkeys([args.tag, *other_tags]):
            if tag != args.dated_tag:
                publish_alias(*upstream, tag, digests[upstream[0]])
        # Downstream builds observe noirolabs only after every replica verifies.
        for destination in [*destinations[1:], upstream]:
            publish_alias(*destination, args.z_tag, digests[destination[0]])
        require_current()
        receipt["state"] = "complete"
        return 0
    except (OSError, RuntimeError, ValueError, KeyError, TypeError, StopIteration):
        receipt["state"] = "partial" if receipt["references"] else "failed"
        receipt["critical_failure"] = receipt.get("critical_failure") or "image-publication-failed"
        print(f"{args.image}: {receipt['critical_failure']}", file=sys.stderr)
        return 1
    finally:
        receipt["finished_at"] = stamp()
        write(receipt_path, receipt)
        # A failed image still has publishable scan and publication evidence.
        if args.image not in ("opflex-build", "opflex-build-base"):
            row = {"registry": "quay.io/noiro", "image": args.image, "tag": args.tag,
                   "other_tags": other_tags, "sha": expected_id,
                   "base_image": scan_data.get("base", {}).get("provenance", {}).get("reference", args.base_image),
                   "image_z_tag": args.z_tag, "dated_tag": args.dated_tag,
                   "scan": scan_data, "scan_policy": policy, "publication": receipt,
                   "build_inputs": build_inputs, "build_input_error": build_input_error,
                   "reports": {kind: f"reports/{args.image}/{kind}.txt" for kind in ("sbom", "cve", "cve-base")}}
            for kind in ("scan", "trivy"):
                if (report_dir / (kind + ".json")).exists():
                    row["reports"][kind] = f"reports/{args.image}/{kind}.json"
            for target, filename in (("image", "cve"), ("base", "cve-base")):
                if (report_dir / (filename + ".json")).exists():
                    row["reports"]["grype-" + target] = f"reports/{args.image}/{filename}.json"
            if build_inputs:
                if args.image == "opflex":
                    row["reports"]["build-input"] = "opflex-build-base-input.txt"
                    row["reports"]["build-input-provenance"] = "base-provenance/opflex-build.json"
                else:
                    row["reports"]["build-input-provenance"] = "base-provenance/aci-iptables-base.json"
            metadata = directory / "image-metadata.jsonl"
            metadata.parent.mkdir(parents=True, exist_ok=True)
            with metadata.open("a", encoding="utf-8") as stream:
                stream.write(json.dumps(row, sort_keys=True) + "\n")


def main():
    check_args = sys.argv[1:]
    if check_args in (["check-current"], ["check-current", "--opflex-base"]):
        try:
            PublicationGuard(opflex_base=check_args[-1] == "--opflex-base").check()
        except SupersededOpFlexBaseRun as exc:
            sys.exit(str(exc))
        except (ValueError, OSError, subprocess.SubprocessError, KeyError, TypeError, AttributeError):
            sys.exit("Release tag and latest GitHub Actions run could not be verified")
        return
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("artifacts", "registry", "image", "tag", "other-tags", "base-image", "z-tag", "dated-tag", "quay-config"):
        parser.add_argument("--" + name, required=True)
    parser.add_argument("--timeout", type=float, default=180)
    args = parser.parse_args()
    sys.exit(publish(args))


if __name__ == "__main__":
    main()
