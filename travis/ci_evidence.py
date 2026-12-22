#!/usr/bin/env python3
"""Prepare immutable release evidence without a status credential; publish data only.

Image metadata is JSONL, relative to its own directory, with registry, image, tag,
other_tags (list or CSV), sha, base_image, reports {sbom,cve,cve-base,buildlog}.
Optional image_z_tag and dated_tag override the legacy tag-derived defaults.
Preparation requires preinstalled Docker and Trivy; scan failures remain fatal.
Package promotion uses a read-only complete cicd-status checkout for historical
artifacts. Publication uses Git. Production image status also verifies the tag
and workflow run against GitHub before each push. Production ACC image refresh
rechecks the signed tag identity before each push.
"""

import argparse
import copy
from datetime import datetime, timedelta
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit
from zoneinfo import ZoneInfo

import yaml
from image_identity import manifest_digest, registry_manifest_args, repository_of
from image_publication import PublicationGuard
from scan_result import observation

SCHEMA_VERSION = 1
TIMEOUT = 180
DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]*\Z")
SHA = re.compile(r"[0-9a-f]{40}(?:[0-9a-f]{24})?\Z")
REPORTS = {"sbom", "cve", "cve-base", "buildlog", "scan", "trivy", "grype-image", "grype-base", "build-input", "build-input-provenance"}


class EvidenceError(RuntimeError):
    pass


def clean_environment():
    # Preparation must never pass status/publishing secrets to external tools.
    return {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_")
            and not re.search(r"TOKEN|PASSWORD|PASSWD|PSWD|(?:^|_)PASS(?:$|_)|SECRET|TAGGER|ASKPASS", k, re.I)}


def run(command, *, cwd=None, env=None, timeout=TIMEOUT, binary=False):
    try:
        return subprocess.run(command, cwd=cwd, env=env, check=True, text=not binary,
                              stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                              timeout=timeout).stdout
    except subprocess.TimeoutExpired as exc:
        raise EvidenceError(f"{command[0]} operation timed out") from exc
    except subprocess.CalledProcessError as exc:
        # Child output can contain credentials supplied by external programs.
        raise EvidenceError(f"{command[0]} operation failed (exit {exc.returncode})") from exc


def relative_path(value):
    if not isinstance(value, str) or not value or "\\" in value:
        raise EvidenceError("invalid relative artifact path")
    path = PurePosixPath(value)
    if path.is_absolute() or any(part in ("", ".", "..") for part in value.split("/")):
        raise EvidenceError("artifact paths must be relative without traversal")
    return path


def local_file(root, relative):
    relative_path(relative)
    root = Path(root).resolve()
    path = root / relative
    current = root
    for part in PurePosixPath(relative).parts:
        current /= part
        if current.is_symlink():
            raise EvidenceError("symlink artifacts are not permitted")
    if not path.is_file() or not path.resolve().is_relative_to(root):
        raise EvidenceError(f"missing artifact: {relative}")
    return path


def valid_name(value, description):
    if not isinstance(value, str) or not NAME.fullmatch(value):
        raise EvidenceError(f"invalid {description}")
    return value


def digest_file(path):
    digest = hashlib.sha256()
    with open(path, "rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def now():
    return datetime.now(ZoneInfo("America/Los_Angeles")).strftime("%Y-%m-%d %H:%M:%S %Z")


def severity(text):
    values = []
    started = False
    for line in text.splitlines():
        if not started:
            started = "SEVERITY" in line
            continue
        if not line.strip():
            break
        matches = re.findall(r"\b(Critical|High|Medium|Low|Unknown|Negligible)\b", line)
        if not matches:
            break
        values.append("Unknown" if matches[-1] == "Negligible" else matches[-1])
    return [{key: values.count(value) for key, value in
             zip("CHMLU", ("Critical", "High", "Medium", "Low", "Unknown"))}]


def legacy_counts(text):
    if "No vulnerabilities found" in text:
        return dict.fromkeys("CHMLU", 0)
    lines = text.splitlines()
    index = next((index for index, line in enumerate(lines) if "SEVERITY" in line), None)
    if index is None:
        return None
    rows = []
    for line in lines[index + 1:]:
        if not line.strip():
            break
        if not re.search(r"\b(Critical|High|Medium|Low|Unknown|Negligible)\b", line):
            return None
        rows.append(line)
    return severity(text)[0] if rows else None


def validate_observation(value):
    if not isinstance(value, dict) or value.get("state") not in ("ok", "unavailable", "queued", "unsupported", "error"):
        raise EvidenceError("invalid scan observation state")
    if value.get("digest") and not DIGEST.fullmatch(value["digest"]):
        raise EvidenceError("invalid scan target digest")
    counts = value.get("counts")
    if value["state"] == "ok":
        if not isinstance(counts, dict) or set(counts) != set("CHMLU") or any(type(number) is not int or number < 0 for number in counts.values()):
            raise EvidenceError("successful scan requires complete counts")
    elif counts is not None:
        raise EvidenceError("failed scan may not contain current counts")


def report_counts(text):
    """Read known report formats without turning unavailable data into zero."""
    try:
        payload = json.loads(text)
    except json.JSONDecodeError:
        if text.lstrip("\ufeff \t\r\n").startswith(("{", "[")):
            return None
        return legacy_counts(text)
    try:
        validate_observation(payload)
        return payload["counts"] if payload["state"] == "ok" else None
    except (ValueError, KeyError, TypeError, EvidenceError):
        return None


def identity(args):
    for key in ("release_tag", "trigger_tag", "upstream_id", "run_id"):
        valid_name(getattr(args, key), key)
    if not isinstance(args.source_repository, str) or not re.fullmatch(
            r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", args.source_repository):
        raise EvidenceError("invalid source repository")
    if not args.source_sha or not SHA.fullmatch(args.source_sha):
        raise EvidenceError("source SHA must be a complete Git commit ID")
    number = args.run_number or args.run_id
    if not re.fullmatch(r"[1-9][0-9]*", number) or not re.fullmatch(r"[1-9][0-9]*", args.run_attempt):
        raise EvidenceError("run number and attempt must be positive integers")
    cicd_sha = run(["git", "rev-parse", "HEAD"], cwd=Path(__file__).resolve().parent,
                   env=clean_environment()).strip()
    return {"source": {"repository": args.source_repository, "sha": args.source_sha},
            "cicd": {"sha": cicd_sha},
            "run": {"id": args.run_id, "number": number, "attempt": args.run_attempt, "url": args.run_url,
                    "trigger_tag": args.trigger_tag, "upstream_id": args.upstream_id}}


class Builder:
    def __init__(self, args, kind, stream, directory):
        self.target = Path(args.bundle)
        if self.target.exists():
            raise EvidenceError("bundle destination already exists")
        self.temp = Path(tempfile.mkdtemp(prefix="ci-evidence-"))
        self.manifest = {"schema_version": SCHEMA_VERSION, "kind": kind,
                         "release_tag": args.release_tag, "stream": stream,
                         "directory": directory, "prepared_at": now(),
                         **identity(args), "records": [], "failed_records": [], "observations": [], "images": [], "files": [], "retained_files": []}

    def retain(self, source):
        name = valid_name(Path(source).name, "retained artifact filename")
        if Path(source).is_symlink() or not Path(source).is_file():
            raise EvidenceError("retained artifact must be a regular file")
        destination = self.temp / "retained" / name
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, destination)
        self.manifest["retained_files"].append({"path": "retained/" + name, "sha256": digest_file(destination),
                                                 "size": destination.stat().st_size})

    def add(self, source, destination):
        relative_path(destination)
        if any(item["path"] == destination for item in self.manifest["files"]):
            raise EvidenceError("duplicate artifact destination")
        source = Path(source)
        if source.is_symlink() or not source.is_file():
            raise EvidenceError("artifact source must be a regular file")
        target = self.temp / "artifacts" / destination
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
        self.manifest["files"].append({"path": destination, "size": target.stat().st_size,
                                       "sha256": digest_file(target)})

    def finish(self):
        (self.temp / "manifest.json").write_text(
            json.dumps(self.manifest, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        validate_bundle(self.temp)
        self.target.parent.mkdir(parents=True, exist_ok=True)
        # copy then rename on the destination filesystem, including /tmp -> workspace.
        staging = Path(tempfile.mkdtemp(prefix=".ci-evidence-", dir=self.target.parent))
        try:
            shutil.copytree(self.temp, staging, dirs_exist_ok=True)
            staging.rename(self.target)
        finally:
            shutil.rmtree(staging, ignore_errors=True)
            shutil.rmtree(self.temp, ignore_errors=True)


def resolve_digest(reference, observations, *, pull=True, expected_image_id=None):
    env = clean_environment()
    repository = repository_of(reference)
    if pull:
        digest = manifest_digest(run(registry_manifest_args(reference), env=env), reference)
        immutable = f"{repository}@{digest}"
        run(["docker", "pull", "--platform", "linux/amd64", immutable], env=env)
        if expected_image_id:
            observed_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", immutable], env=env).strip()
            if observed_id != expected_image_id:
                raise EvidenceError("published manifest refers to a different built image ID")
    else:
        # Old producer metadata has no exact remote base proof. Trust a local
        # digest only when there is one unambiguous candidate for that base.
        raw = run(["docker", "image", "inspect", "--format", "{{json .RepoDigests}}", reference], env=env)
        candidates = set()
        for item in json.loads(raw) or []:
            name, separator, value = item.partition("@")
            if (separator and name.removeprefix("docker.io/") == repository.removeprefix("docker.io/")
                    and DIGEST.fullmatch(value) and ("@" not in reference or reference.endswith("@" + value))):
                candidates.add(value)
        if len(candidates) != 1:
            raise EvidenceError(f"no unambiguous repository digest for {reference}")
        digest = candidates.pop()
    observations.append({"reference": reference, "digest": digest})
    return digest.removeprefix("sha256:")


def commit_record(args):
    return [{"link": f"https://github.com/{args.source_repository}/commit/{args.source_sha}",
             "sha": args.source_sha}]


def generated_log(args, directory):
    path = directory / "buildlog.txt"
    path.write_text(f"GitHub Actions run: {args.run_url}\nSource commit: {args.source_sha}\n"
                    f"Trigger tag: {args.trigger_tag}\n", encoding="utf-8")
    return path


def validate_current_image_receipt(row, z_tag, dated_tag, expected_base):
    proofs = row.get("build_inputs", [])
    if (row.get("build_input_error") or len(proofs) != 1
            or proofs[0].get("role") != "opflex-build-base"
            or proofs[0].get("digest") != expected_base or proofs[0].get("immutable") is not True
            or proofs[0].get("reference") != f"quay.io/noirolabs/opflex-build-base@{expected_base}"):
        raise EvidenceError("image evidence lacks its approved OpFlex build-input proof")
    receipt = row.get("publication") or {}
    if (receipt.get("schema_version") != 1 or receipt.get("image") != row["image"]
            or receipt.get("image_id") != row["sha"] or not DIGEST.fullmatch(row["sha"] or "")
            or receipt.get("state") != "complete"):
        raise EvidenceError("trusted image metadata requires a complete publication receipt")
    repositories = {"noirolabs": "quay.io/noirolabs", "quay": "quay.io/noiro", "docker": "docker.io/noiro"}
    published = {}
    for entry in receipt.get("references", []):
        registry = entry.get("registry")
        tag = valid_name(entry.get("tag"), "receipt image tag")
        if (registry not in repositories or entry.get("reference") != f"{repositories[registry]}/{row['image']}:{tag}"
                or entry.get("image_id") != row["sha"] or not DIGEST.fullmatch(entry.get("digest", ""))
                or (registry, tag) in published):
            raise EvidenceError("image publication receipt contains an invalid verified destination")
        published[registry, tag] = entry["digest"]
    for registry in repositories:
        dated = published.get((registry, dated_tag))
        if not dated or dated != published.get((registry, z_tag)):
            raise EvidenceError("image publication receipt lacks matching dated and rolling manifests")


def prepare_images(args):
    metadata = Path(args.metadata)
    rows = [json.loads(line) for line in metadata.read_text(encoding="utf-8").splitlines() if line.strip()]
    if not rows:
        raise EvidenceError("metadata contains no images")
    images = [valid_name(row["image"], "image name") for row in rows]
    if len(set(images)) != len(images):
        raise EvidenceError("duplicate image metadata")
    if args.expected_images is not None:
        expected = [valid_name(name, "expected image") for name in args.expected_images.split(",")]
        if len(set(expected)) != len(expected) or set(images) != set(expected):
            raise EvidenceError("metadata differs from expected image cohort")
    if args.expected_build_base_digest and not DIGEST.fullmatch(args.expected_build_base_digest):
        raise EvidenceError("invalid approved OpFlex build-base digest")
    builder = Builder(args, "images", args.release_tag + ".z", "z")
    try:
        for row, image in zip(rows, images):
            registry = row["registry"]
            if not re.fullmatch(r"[A-Za-z0-9.-]+(?::[0-9]+)?/[A-Za-z0-9_./-]+", registry):
                raise EvidenceError("invalid image registry")
            for key in ("tag", "base_image", "other_tags"):
                if not row.get(key):
                    raise EvidenceError(f"missing image metadata: {key}")
            if not row.get("publication") and not DIGEST.fullmatch(row.get("sha") or ""):
                raise EvidenceError("image sha must be a Docker image ID")
            if DIGEST.fullmatch(row.get("sha") or ""):
                builder.manifest["images"].append({"name": image, "image_id": row["sha"]})
            tags = row["other_tags"]
            if isinstance(tags, str):
                tags = tags.split(",")
            z_tag = valid_name(row.get("image_z_tag") or os.environ.get("IMAGE_Z_TAG") or
                               f"{args.release_tag}.{args.upstream_id}.z", "image z tag")
            dated_tag = row.get("dated_tag") or os.environ.get("GHA_DATED_IMAGE_TAG") or tags[-1]
            valid_name(dated_tag, "dated tag")
            if dated_tag == z_tag:
                raise EvidenceError("dated tag and z tag must differ")
            reports = row["reports"]
            if not isinstance(reports, dict) or not {"sbom", "cve", "cve-base"}.issubset(reports):
                raise EvidenceError("missing per-image reports")
            if set(reports) - REPORTS:
                raise EvidenceError("unknown report kind")
            paths = {key: local_file(metadata.parent, value) for key, value in reports.items()}
            if "buildlog" not in paths:
                paths["buildlog"] = generated_log(args, builder.temp)
            scan_policy = row.get("scan_policy", "fatal")
            publication = row.get("publication")
            publication_failed = bool(publication) and publication.get("state") != "complete"
            if args.expected_build_base_digest and not publication_failed:
                validate_current_image_receipt(row, z_tag, dated_tag, args.expected_build_base_digest)
            prefix = f"release_artifacts/{args.release_tag}/z/{image}/"
            if publication_failed:
                prefix += f"failures/{args.run_id}-{args.run_attempt}/"
            prefix += args.release_tag
            grype = paths["cve"].read_text(encoding="utf-8")
            scan_data = copy.deepcopy(row.get("scan") or {})
            base_digest = scan_data.get("base", {}).get("base_repository_digest", "").removeprefix("sha256:")
            registry_records = {"quay": [], "docker": []}
            if row.get("publication"):
                # Receipts describe only verified attempts; never read an old
                # alias after a partial push and report it as this build.
                for item in row["publication"].get("references", []):
                    if not DIGEST.fullmatch(item.get("digest", "")):
                        raise EvidenceError("invalid publication receipt digest")
                    builder.manifest["observations"].append({"reference": item["reference"], "digest": item["digest"]})
                    key = item["registry"]
                    if key in registry_records:
                        digest = item["digest"].removeprefix("sha256:")
                        link = (f"https://hub.docker.com/layers/noiro/{image}/{item['tag']}/images/sha256-{digest}?context=explore"
                                if key == "docker" else "https://" + item["reference"])
                        registry_records[key].append({"tag": item["tag"], "sha": digest, "link": link})
                for values in registry_records.values():
                    values.sort(key=lambda value: (value["tag"] != z_tag, value["tag"]))
            else:
                base_digest = resolve_digest(row["base_image"], builder.manifest["observations"], pull=False)
                for tag in (z_tag, dated_tag):
                    quay = resolve_digest(f"{registry}/{image}:{tag}", builder.manifest["observations"], expected_image_id=row["sha"])
                    docker = resolve_digest(f"noiro/{image}:{tag}", builder.manifest["observations"], expected_image_id=row["sha"])
                    registry_records["quay"].append({"tag": tag, "sha": quay, "link": f"https://{registry}/{image}:{tag}"})
                    registry_records["docker"].append({"tag": tag, "sha": docker,
                                                       "link": f"https://hub.docker.com/layers/noiro/{image}/{tag}/images/sha256-{docker}?context=explore"})
            if not scan_data:
                # Older retained text reports are visible, with no invented
                # freshness or successful empty scan when input is absent.
                counts = legacy_counts(grype)
                scan_data["image"] = observation("ok" if counts is not None else "error", digest=row.get("sha"), scanner="grype-legacy",
                                                 report=prefix + "-cve.txt", counts=counts)
                base_text = paths["cve-base"].read_text(encoding="utf-8")
                base_counts = legacy_counts(base_text)
                scan_data["base"] = observation("ok" if base_counts is not None else "error", digest="sha256:" + base_digest,
                                                scanner="grype-legacy", report=prefix + "-cve-base.txt",
                                                counts=base_counts)
                scan_data["trivy"] = observation("queued", reason="not-collected-by-legacy-build")
            for target in ("image", "base"):
                validate_observation(scan_data[target])
            if scan_data["image"].get("digest") and scan_data["image"]["digest"] != row.get("sha"):
                raise EvidenceError("scan observation does not match built image ID")
            combined = builder.temp / f"{image}-cve.txt"
            combined.write_text(grype, encoding="utf-8")
            paths["cve"] = combined
            for key, path in paths.items():
                builder.add(path, f"docs/{prefix}-{key}.txt")
            base_record = {"cve": prefix + "-cve-base.txt"}
            if base_digest:
                base_record["sha"] = base_digest
            if scan_data["base"].get("state") == "ok":
                base_record["severity"] = [scan_data["base"]["counts"]]
            for target, suffix in (("image", "cve"), ("base", "cve-base")):
                immutable = (f"release_artifacts/{args.release_tag}/z/{image}/scans/"
                             f"{args.run_id}-{args.run_attempt}/{suffix}.txt")
                builder.add(paths[suffix], "docs/" + immutable)
                scan_data[target]["report"] = immutable
                if scan_data[target].get("last_success"):
                    scan_data[target]["last_success"]["report"] = scan_data[target]["report"]
            record = {"name": image, "commit": commit_record(args), **registry_records,
                      "base-image": [base_record],
                      "sbom": prefix + "-sbom.txt", "cve": prefix + "-cve.txt",
                      "build-logs": prefix + "-buildlog.txt", "build-time": builder.manifest["prepared_at"],
                      "severity_type": "grype"}
            if scan_policy not in ("fatal", "advisory"):
                raise EvidenceError("unknown scan policy in metadata")
            if scan_policy == "advisory":
                record["scan"] = {"build": {key: scan_data[key] for key in ("image", "base")}}
                record["scan-tools"] = {key: value for key, value in scan_data.items() if key not in ("image", "base")}
            if scan_data["image"].get("state") == "ok":
                record["severity"] = [scan_data["image"]["counts"]]
            if row.get("publication"):
                record["publication"] = copy.deepcopy(row["publication"])
                publication_file = builder.temp / (image + "-publication.json")
                publication_file.write_text(json.dumps(row["publication"], sort_keys=True) + "\n")
                builder.add(publication_file, "docs/" + prefix + "-publication.json")
            for build_input in row.get("build_inputs", []):
                if (build_input.get("captured_before_build") is not True or not DIGEST.fullmatch(build_input.get("digest", ""))
                        or not DIGEST.fullmatch(build_input.get("image_id", ""))):
                    raise EvidenceError("invalid bound build input proof")
                if build_input not in builder.manifest.setdefault("build_inputs", []):
                    builder.manifest["build_inputs"].append(copy.deepcopy(build_input))
            if publication_failed:
                builder.manifest["failed_records"].append(record)
                builder.manifest["images"] = [item for item in builder.manifest["images"] if item["name"] != image]
            else:
                builder.manifest["records"].append(record)
        builder.finish()
    finally:
        shutil.rmtree(builder.temp, ignore_errors=True)


def historical_artifacts(checkout, image, release, quay_digest, docker_matches):
    """Select the existing z evidence or the historical commit matching image ID."""
    current = image["quay"][0]["sha"]
    if current == quay_digest and docker_matches:
        return checkout, None
    ref = f"quay.io/noiro/{image['name']}@sha256:{quay_digest}"
    image_id = run(["docker", "image", "inspect", "--format", "{{.Id}}", ref], env=clean_environment()).strip()
    if not DIGEST.fullmatch(image_id):
        raise EvidenceError("invalid promoted image ID")
    commits = run(["git", "log", "--fixed-strings", "--grep=" + image_id, "--format=%H"],
                  cwd=checkout, env=clean_environment()).splitlines()
    if not commits:
        raise EvidenceError("no historical evidence for promoted image ID")
    directory = Path(tempfile.mkdtemp(prefix="ci-history-"))
    prefix = f"docs/release_artifacts/{release}/z/{image['name']}"
    names = run(["git", "ls-tree", "-r", "--name-only", commits[0], "--", prefix],
                cwd=checkout, env=clean_environment()).splitlines()
    if not names:
        raise EvidenceError("historical image artifacts are missing")
    for name in names:
        relative_path(name)
        mode = run(["git", "ls-tree", commits[0], "--", name], cwd=checkout,
                   env=clean_environment()).split()[0]
        if mode != "100644" and mode != "100755":
            raise EvidenceError("historical symlink artifacts are not permitted")
        target = directory / name
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(run(["git", "show", f"{commits[0]}:{name}"], cwd=checkout,
                               env=clean_environment(), binary=True))
    historical_status = directory / "docs/release_artifacts/releases.yaml"
    historical_status.parent.mkdir(parents=True, exist_ok=True)
    historical_status.write_text(run(["git", "show", commits[0] + ":docs/release_artifacts/releases.yaml"],
                                     cwd=checkout, env=clean_environment()), encoding="utf-8")
    return directory, directory


def fingerprint(value):
    return hashlib.sha256(json.dumps(value, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def selected_stream(data, release_tag, stream):
    release = next((item for item in (data or {}).get("releases", []) if item.get("release_tag") == release_tag), None)
    target = next((item for item in (release or {}).get("release_streams", []) if item.get("release_name") == stream), None)
    return release, target


def stream_identity(args):
    if args.mode == "rc":
        if not args.rc_number or not re.fullmatch(r"[1-9][0-9]*", args.rc_number):
            raise EvidenceError("--rc-number must be positive for RC preparation")
        return "rc" + args.rc_number, args.release_tag + ".rc" + args.rc_number
    return ("r", args.release_tag) if args.mode == "release" else ("z", args.release_tag + ".z")


def status_target(args, required=False):
    if not args.status_checkout:
        raise EvidenceError("release evidence requires --status-checkout")
    checkout = Path(args.status_checkout).resolve()
    status = yaml.safe_load(local_file(checkout, "docs/release_artifacts/releases.yaml").read_text())
    _, stream = stream_identity(args)
    release, target = selected_stream(status, args.release_tag, stream)
    if release is None or (required and (target is None or not target.get("acc_provision"))):
        raise EvidenceError("selected existing release/stream package is missing")
    return checkout, status, release, target


def selection_key(manifest):
    return manifest["source"]["repository"] + ":" + ",".join(sorted(record["name"] for record in manifest["records"]))


def evidence_index(checkout, manifest):
    path = safe_destination(checkout, f"docs/release_artifacts/{manifest['release_tag']}/{manifest['directory']}/.ci-evidence.json")
    index = json.loads(path.read_text()) if path.exists() else {"schema_version": 1, "components": {}}
    if index.get("schema_version") != 1 or not isinstance(index.get("components"), dict):
        raise EvidenceError("invalid publication identity index")
    return path, index


def capture_selection(manifest, checkout, explicit=False):
    _, index = evidence_index(checkout, manifest)
    current = index.get("image_selections", {}).get(selection_key(manifest))
    if current is not None or explicit:
        manifest["image_selection_base"] = current


def existing_image_proof(checkout, target):
    records = target.get("container_images", [])
    if not records:
        raise EvidenceError("package-only update requires a complete existing image cohort")
    selection = {}
    files = {}
    for record in records:
        name = valid_name(record["name"], "image name")
        if name in selection:
            raise EvidenceError("status contains duplicate image records")
        registries = ("quay", "docker") if record.get("quay") or record.get("docker") else ("rehearsal",)
        aliases = {}
        for registry in registries:
            rows = record.get(registry, [])
            if len(rows) != 1 or not DIGEST.fullmatch("sha256:" + rows[0].get("sha", "")):
                raise EvidenceError("status image needs one exact digest per selected registry")
            aliases[registry] = {
                "tag": valid_name(rows[0]["tag"], "image tag"),
                "digest": "sha256:" + rows[0]["sha"],
                "link": rows[0].get("link"),
            }
        selection[name] = {
            "aliases": aliases,
            "commit": record.get("commit"),
            "image_id": record.get("publication", {}).get("image_id"),
            "original_base_digests": [row.get("sha") for row in record.get("base-image-original", [])],
            "reports": {key: record[key] for key in ("sbom", "build-logs")},
        }
        # Scan observations and report paths can change without a new build.
        for key in ("sbom", "build-logs"):
            path = "docs/" + str(relative_path(record[key]))
            files[path] = digest_file(local_file(checkout, path))
    return {"names": sorted(selection), "records_sha256": fingerprint(selection), "files": files}


def status_image_digests(records):
    digests = {}
    for record in records:
        name = valid_name(record["name"], "image name")
        if name in digests:
            raise EvidenceError("status contains duplicate image records")
        digests[name] = {}
        for key in ("quay", "docker"):
            rows = record.get(key, [])
            if len(rows) != 1 or not DIGEST.fullmatch("sha256:" + rows[0].get("sha", "")):
                raise EvidenceError("status image needs one exact digest per consumer registry")
            digests[name][key] = "sha256:" + rows[0]["sha"]
    return digests


def check_status_image_digests(records, approval):
    expected = approval.get("status_image_digests")
    if not expected or status_image_digests(records) != expected:
        raise EvidenceError("selected image digests differ from the approved release inputs")


def read_release_approval(path, manifest):
    path = Path(path)
    approval = json.loads(local_file(path.parent, path.name).read_text())
    trigger = manifest["run"]["trigger_tag"]
    source = manifest["source"]["sha"]
    cicd = manifest["cicd"]["sha"]
    if (not isinstance(approval, dict) or approval.get("schema_version") != 1
            or approval.get("tag") != trigger or approval.get("source_sha") != source
            or approval.get("cicd_commit") != cicd or not SHA.fullmatch(str(approval.get("tag_object", "")))
            or not re.fullmatch(r"[0-9a-f]{64}", str(approval.get("input_lock_sha256", "")))):
        raise EvidenceError("status authorization differs from the prepared release")
    if manifest["kind"] == "image-refresh":
        package = approval.get("package", {})
        if (approval["tag_object"] != manifest["run"].get("tag_object") or not isinstance(package, dict)
                or package.get("name") != "acc-provision" or package.get("version") != trigger
                or package.get("index") != "pypi" or package.get("source_sha") != source
                or package.get("cicd_commit") != cicd):
            raise EvidenceError("image refresh authorization differs from the signed tag or package")
    return {key: approval[key] for key in ("tag_object", "input_lock_sha256", "status_image_digests")}


def prepare_image_refresh(args):
    directory, stream = stream_identity(args)
    if directory == "z":
        raise EvidenceError("rolling preview cannot refresh release image status")
    checkout, status, release, target = status_target(args, required=True)
    builder = Builder(args, "image-refresh", stream, directory)
    try:
        for key in ("images", "retained_files"):
            del builder.manifest[key]
        if not SHA.fullmatch(args.tag_object or ""):
            raise EvidenceError("refresh requires the captured raw tag object")
        raw = args.trigger_tag
        grammar = re.escape(args.release_tag) + (r"rc" + args.rc_number if args.mode == "rc" else "")
        if not re.fullmatch(grammar, raw):
            raise EvidenceError("refresh raw tag does not match release intent")
        builder.manifest["run"]["tag_object"] = args.tag_object
        if args.authorization:
            builder.manifest["release_approval"] = read_release_approval(args.authorization, builder.manifest)
        builder.manifest["known_package"] = {"record_sha256": fingerprint(target["acc_provision"])}
        select_existing_images(args, builder, checkout, release)
        if "release_approval" in builder.manifest:
            check_status_image_digests(builder.manifest["records"], builder.manifest["release_approval"])
        capture_selection(builder.manifest, checkout, explicit=True)
        names = [record["name"] for record in builder.manifest["records"]]
        expected = args.expected_images.split(",")
        if not expected or len(set(expected)) != len(expected) or set(names) != set(expected):
            raise EvidenceError("refresh requires the complete expected image cohort")
        builder.finish()
    finally:
        shutil.rmtree(builder.temp, ignore_errors=True)


def package_status_route(args):
    """Select the data path; publication still validates all retained evidence."""
    if args.mode == "z":
        if not args.receipt:
            raise EvidenceError("preview requires a successful verified package receipt")
        result = {"kind": "package"}
    else:
        checkout, status, release, target = status_target(args)
        known = (target or {}).get("acc_provision", [])
        package_only = args.mode == "release" and re.fullmatch(
            re.escape(args.release_tag) + r"\.post[1-9][0-9]*", args.version)
        root = "https://pypi.org" if args.index == "pypi" else "https://test.pypi.org"
        matches = any(item.get("tag") == args.version and item.get("link", "").startswith(root + "/") for item in known)
        if not args.receipt:
            if package_only:
                raise EvidenceError("package-only update requires a verified upload receipt")
            if not matches:
                raise EvidenceError("failed package attempt has no matching selected release package")
            result = {"kind": "image-refresh"}
        else:
            receipt = json.loads(local_file(Path(args.receipt).parent, Path(args.receipt).name).read_text())
            if receipt.get("verified") is not True or receipt.get("schema_version") != 1:
                raise EvidenceError("package route requires a verified upload receipt")
            selected = receipt.get("package", {})
            if selected.get("version") != args.version or selected.get("index") != args.index:
                raise EvidenceError("package route receipt differs from requested version/index")
            result = {"kind": "image-refresh" if not package_only and receipt.get("reused_existing") is True and matches else "package"}
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(result, sort_keys=True) + "\n")


def guard_current_state(checkout, data, manifest, receipt, index):
    _, target = selected_stream(data, manifest["release_tag"], manifest["stream"])
    package = (target or {}).get("acc_provision", [])
    package_only = manifest.get("package_only")
    if manifest["kind"] == "package" and manifest["directory"] == "r" and not package_only:
        post_tag = re.escape(manifest["release_tag"]) + r"\.post[1-9][0-9]*"
        if any(re.fullmatch(post_tag, row.get("tag", "")) for row in package):
            raise EvidenceError("newer post-release package is already recorded")
    if manifest["kind"] == "image-refresh":
        if not package or fingerprint(package) != manifest["known_package"]["record_sha256"]:
            raise EvidenceError("selected package changed; re-prepare image refresh")
    if "prior_package" in manifest and not package_only:
        expected = manifest["prior_package"]["record_sha256"]
        if (fingerprint(package) if target else None) != expected:
            raise EvidenceError("selected package changed; re-prepare package status")
    if not package_only and receipt and receipt.get("reused_existing") is True:
        proposed = manifest["package"]
        selected = manifest["package_artifact"]
        root = "https://pypi.org" if selected["index"] == "pypi" else "https://test.pypi.org"
        matching = any(item.get("tag") == selected["version"] and item.get("link", "").startswith(root + "/") for item in package)
        if matching and package != proposed:
            raise EvidenceError("known package provenance is immutable; use prepare-image-refresh")
    if package_only:
        if not target or existing_image_proof(checkout, target) != manifest["existing_images"]:
            raise EvidenceError("approved existing image cohort changed; re-prepare package-only update")
        if "release_approval" in manifest:
            check_status_image_digests(target["container_images"], manifest["release_approval"])
        if package != manifest["package"]:
            selected = manifest["package_artifact"]
            root = "https://pypi.org" if selected["index"] == "pypi" else "https://test.pypi.org"
            pattern = re.escape(manifest["release_tag"]) + r"(?:\.post([1-9][0-9]*))?"
            current_tag = package[0].get("tag", "") if len(package) == 1 else ""
            current = re.fullmatch(pattern, current_tag)
            if not current or not package[0].get("link", "").startswith(root + "/"):
                raise EvidenceError("selected stable package version or index changed")
            current_number = int(current.group(1) or 0)
            selected_number = int(selected["version"].rsplit(".post", 1)[1])
            if current_number == selected_number:
                raise EvidenceError("known package provenance is immutable")
            if current_number > selected_number:
                raise EvidenceError("newer post-release package is already recorded")
            prior = manifest["prior_package"]
            if fingerprint(package) != prior["record_sha256"]:
                previous = re.fullmatch(pattern, prior.get("version") or "")
                if (not receipt or receipt.get("verified") is not True or not previous
                        or int(previous.group(1) or 0) >= current_number):
                    raise EvidenceError("selected package changed; re-prepare package status")
    selects = manifest["kind"] in ("package", "image-refresh") and manifest["directory"] != "z" and manifest["records"]
    if selects:
        current = index.setdefault("image_selections", {}).get(selection_key(manifest))
        if current != manifest.get("image_selection_base"):
            raise EvidenceError("image selection changed; re-prepare against current image evidence")
        index["image_selections"][selection_key(manifest)] = fingerprint({"records": manifest["records"],
            "files": [item for item in manifest["files"] if PurePosixPath(item["path"]).parts[4] != "acc-provision"]})


def select_existing_images(args, builder, checkout, release):
    """Read existing aliases and copy their retained evidence; never writes tags."""
    directory = builder.manifest["directory"]
    z = next(item for item in release["release_streams"] if item["release_name"] == args.release_tag + ".z")
    tag = f"{args.release_tag}.{args.upstream_id}"
    if args.mode == "rc":
        tag += ".rc" + args.rc_number
    for original in z["container_images"]:
        image = copy.deepcopy(original)
        name = valid_name(image["name"], "image name")
        quay = resolve_digest(f"quay.io/noiro/{name}:{tag}", builder.manifest["observations"])
        docker = resolve_digest(f"noiro/{name}:{tag}", builder.manifest["observations"])
        # Historical selection also checks the Docker digest, as legacy did.
        origin, cleanup = historical_artifacts(checkout, image, args.release_tag, quay,
                                               docker == original["docker"][0]["sha"])
        try:
            if cleanup:
                historical = yaml.safe_load(local_file(origin, "docs/release_artifacts/releases.yaml").read_text())
                historical_release = next(item for item in historical["releases"] if item["release_tag"] == args.release_tag)
                historical_stream = next(item for item in historical_release["release_streams"] if item["release_name"] == args.release_tag + ".z")
                image = copy.deepcopy(next(item for item in historical_stream["container_images"] if item["name"] == name))
            if image.get("publication", {}).get("state", "complete") != "complete":
                raise EvidenceError("selected image publication did not complete")
            if image["quay"][0]["sha"] != quay or image["docker"][0]["sha"] != docker:
                raise EvidenceError("existing aliases do not match retained image evidence")
            old_prefix = f"release_artifacts/{args.release_tag}/z/{name}/"
            new_prefix = f"release_artifacts/{args.release_tag}/{directory}/{name}/"
            # Preserve supported historical reports byte-for-byte.
            artifact_root = origin / "docs" / old_prefix
            for source in sorted(artifact_root.rglob("*")):
                if source.is_symlink():
                    raise EvidenceError("symlink release artifact is prohibited")
                relative = source.relative_to(artifact_root).as_posix()
                if source.is_file() and allowed_image_report(args.release_tag, relative, historical=True):
                    builder.add(source, "docs/" + new_prefix + relative)
            record = {k: v for k, v in image.items() if not k.startswith("_")}
            # Refresh observations belong to the independently scheduled
            # target stream; promotion carries build evidence only.
            if isinstance(record.get("scan"), dict):
                record["scan"].pop("refresh", None)
            record.update({"quay": [{"tag": tag, "sha": quay, "link": f"https://quay.io/noiro/{name}:{tag}"}],
                           "docker": [{"tag": tag, "sha": docker, "link": f"https://hub.docker.com/layers/noiro/{name}/{tag}/images/sha256-{docker}?context=explore"}],
                           "sbom": new_prefix + args.release_tag + "-sbom.txt",
                           "cve": new_prefix + args.release_tag + "-cve.txt",
                           "build-logs": new_prefix + args.release_tag + "-buildlog.txt",
                           "build-time": builder.manifest["prepared_at"]})
            build_scan = record.get("scan", {}).get("build", {}).get("image", {})
            if build_scan:
                if build_scan.get("state") == "ok":
                    record["severity"] = [build_scan["counts"]]
                else:
                    record.pop("severity", None)
            else:
                counts = report_counts(local_file(origin, "docs/" + old_prefix + args.release_tag + "-cve.txt").read_text(errors="replace"))
                if counts is None:
                    record.pop("severity", None)
                else:
                    record["severity"] = [counts]
            record["severity_type"] = "grype"
            for field in ("cve_error", "severity_link"):
                record.pop(field, None)
            for base in record.get("base-image", []):
                if base.get("cve", "").startswith(old_prefix):
                    base["cve"] = new_prefix + base["cve"][len(old_prefix):]
            original_path = origin / "docs" / old_prefix / (args.release_tag + "-cve-base-original.txt")
            if not original_path.exists():
                original_path = local_file(origin, "docs/" + old_prefix + args.release_tag + "-cve-base.txt")
            original_destination = "docs/" + new_prefix + args.release_tag + "-cve-base-original.txt"
            if not any(item["path"] == original_destination for item in builder.manifest["files"]):
                builder.add(original_path, original_destination)
            original_text = original_path.read_text(errors="replace")
            original_counts = report_counts(original_text)
            original_base = {"cve": new_prefix + args.release_tag + "-cve-base-original.txt",
                             "severity_type": "grype" if original_counts is not None else "unknown", "date-and-time": builder.manifest["prepared_at"]}
            if record["base-image"][0].get("sha"):
                original_base["sha"] = record["base-image"][0]["sha"]
            if original_counts is not None:
                original_base["severity"] = [original_counts]
            record["base-image-original"] = [original_base]
            for namespace in record.get("scan", {}).values():
                for target in namespace.values():
                    for field in (target, target.get("last_success", {})):
                        if field.get("report", "").startswith(old_prefix):
                            original_report = field["report"]
                            promoted_report = new_prefix + original_report[len(old_prefix):]
                            if not any(item["path"] == "docs/" + promoted_report for item in builder.manifest["files"]):
                                builder.add(local_file(origin, "docs/" + original_report), "docs/" + promoted_report)
                            field["report"] = promoted_report
            sha_path = origin / "docs" / old_prefix / (args.release_tag + "-base-image-sha.txt")
            if sha_path.exists():
                saved_sha = local_file(origin, "docs/" + old_prefix + args.release_tag + "-base-image-sha.txt").read_text().strip().removeprefix("sha256:")
                if re.fullmatch(r"[0-9a-f]{64}", saved_sha):
                    record["base-image-original"][0]["sha"] = saved_sha
            record["update-release-cves-until"] = (datetime.now(ZoneInfo("America/Los_Angeles")) + timedelta(days=730)).strftime("%Y-%m-%d %H:%M:%S %Z")
            builder.manifest["records"].append(record)
        finally:
            if cleanup:
                shutil.rmtree(cleanup)

def prepare_package(args):
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._+-]*", args.version):
        raise EvidenceError("invalid package version")
    directory, stream = "z", args.release_tag + ".z"
    if args.mode == "release":
        directory, stream = "r", args.release_tag
    elif args.mode == "rc":
        if not args.rc_number or not re.fullmatch(r"[1-9][0-9]*", args.rc_number):
            raise EvidenceError("--rc-number must be positive for RC preparation")
        directory, stream = "rc" + args.rc_number, args.release_tag + ".rc" + args.rc_number
    builder = Builder(args, "package", stream, directory)
    try:
        package_only = args.mode == "release" and re.fullmatch(
            re.escape(args.release_tag) + r"\.post[1-9][0-9]*", args.version)
        log_name = args.version if package_only else args.release_tag
        prefix = f"release_artifacts/{args.release_tag}/{directory}/acc-provision/{log_name}"
        artifact = Path(args.artifact)
        valid_name(artifact.name, "package filename")
        registry = urlsplit(args.registry)
        index = {"pypi.org": "pypi", "test.pypi.org": "testpypi"}.get(registry.hostname)
        if registry.scheme != "https" or registry.username or registry.password or not index:
            raise EvidenceError("package status must reference the selected PyPI index")
        validate_package_link(args.registry, args.version, index)
        if index == "pypi":
            if not args.authorization:
                raise EvidenceError("production package status requires release authorization")
            if args.mode == "z":
                raise EvidenceError("production package status requires an RC, stable or post stream")
            builder.manifest["release_approval"] = read_release_approval(args.authorization, builder.manifest)
        builder.manifest["package_artifact"] = {"name": "acc-provision", "version": args.version,
                                                 "index": index, "filename": artifact.name,
                                                 "sha256": digest_file(artifact), "size": artifact.stat().st_size}
        builder.retain(artifact)
        log = Path(args.build_log) if args.build_log else generated_log(args, builder.temp)
        builder.add(log, "docs/" + prefix + "-buildlog.txt")
        builder.manifest["package"] = [{"link": args.registry, "tag": args.version,
                                        "commit": commit_record(args), "build-logs": prefix + "-buildlog.txt",
                                        "build-time": builder.manifest["prepared_at"]}]
        builder.manifest["released"] = args.mode == "release"
        if args.mode != "z" and "post" not in args.version:
            if not args.status_checkout:
                raise EvidenceError("release/RC promotion requires --status-checkout")
            checkout, status, release, target = status_target(args)
            select_existing_images(args, builder, checkout, release)
            capture_selection(builder.manifest, checkout)
        elif args.mode != "z":
            if not package_only:
                raise EvidenceError("package-only updates require canonical R.postN")
            checkout, status, release, target = status_target(args, required=True)
            builder.manifest["package_only"] = True
            prior_package = target["acc_provision"]
            builder.manifest["prior_package"] = {
                "record_sha256": fingerprint(prior_package),
                "version": prior_package[0].get("tag") if len(prior_package) == 1 else None,
            }
            builder.manifest["existing_images"] = existing_image_proof(checkout, target)
        if "release_approval" in builder.manifest:
            records = target["container_images"] if builder.manifest.get("package_only") else builder.manifest["records"]
            check_status_image_digests(records, builder.manifest["release_approval"])
        builder.finish()
    finally:
        shutil.rmtree(builder.temp, ignore_errors=True)


def validate_bundle(root):
    root = Path(root)
    if root.is_symlink():
        raise EvidenceError("bundle root may not be a symlink")
    manifest = json.loads(local_file(root, "manifest.json").read_text(encoding="utf-8"))
    if manifest.get("schema_version") != SCHEMA_VERSION or manifest.get("kind") not in ("images", "package", "image-refresh"):
        raise EvidenceError("unsupported bundle schema")
    release = valid_name(manifest["release_tag"], "release tag")
    directory = manifest["directory"]
    if directory not in ("z", "r") and not re.fullmatch(r"rc[1-9][0-9]*", directory):
        raise EvidenceError("invalid release directory")
    expected_stream = release + ".z" if directory == "z" else release if directory == "r" else release + "." + directory
    if manifest["stream"] != expected_stream:
        raise EvidenceError("stream does not match artifact directory")
    if not SHA.fullmatch(manifest["source"]["sha"]) or not SHA.fullmatch(manifest["cicd"]["sha"]):
        raise EvidenceError("invalid bundle identity")
    if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", manifest["source"]["repository"]):
        raise EvidenceError("invalid bundle source repository")
    for key in ("id", "number", "attempt"):
        if not isinstance(manifest["run"].get(key), str) or not re.fullmatch(r"[1-9][0-9]*", manifest["run"][key]):
            raise EvidenceError("invalid bundle run identity")
    for key in ("trigger_tag", "upstream_id"):
        valid_name(manifest["run"][key], "run " + key)
    if not isinstance(manifest["prepared_at"], str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2} \d{2}:\d{2}:\d{2} (?:PST|PDT)", manifest["prepared_at"]):
        raise EvidenceError("invalid prepared timestamp")
    if manifest["kind"] == "images" and (directory != "z" or "released" in manifest):
        raise EvidenceError("image bundles may update only the z stream")
    if manifest["kind"] == "package" and manifest.get("images"):
        raise EvidenceError("package bundles may not forge image build history")
    if manifest["kind"] == "image-refresh":
        if (directory == "z" or not manifest.get("records") or manifest.get("failed_records") != []
                or any(key in manifest for key in ("package", "package_artifact", "released", "images", "retained_files"))
                or "image_selection_base" not in manifest
                or not re.fullmatch(r"[0-9a-f]{64}", manifest.get("known_package", {}).get("record_sha256", ""))
                or not SHA.fullmatch(manifest["run"].get("tag_object", ""))):
            raise EvidenceError("invalid status-only image-refresh bundle")
        trigger = release + (directory if directory.startswith("rc") else "")
        if manifest["run"]["trigger_tag"] != trigger:
            raise EvidenceError("refresh trigger tag does not match its release stream")
        tag = release + "." + manifest["run"]["upstream_id"] + ("." + directory if directory.startswith("rc") else "")
        observed = {item["reference"]: item["digest"] for item in manifest["observations"]}
        for record in manifest["records"]:
            for key, registry in (("quay", "quay.io/noiro"), ("docker", "noiro")):
                rows = record.get(key, [])
                if (len(rows) != 1 or rows[0].get("tag") != tag
                        or observed.get(f"{registry}/{record['name']}:{tag}") != "sha256:" + rows[0].get("sha", "")):
                    raise EvidenceError("refresh image is not bound to its exact alias observation")
        if "release_approval" in manifest:
            approval = manifest["release_approval"]
            if (not isinstance(approval, dict) or approval.get("tag_object") != manifest["run"]["tag_object"]
                    or not re.fullmatch(r"[0-9a-f]{64}", str(approval.get("input_lock_sha256", "")))):
                raise EvidenceError("invalid image refresh release approval")
            check_status_image_digests(manifest["records"], approval)
    if "image_selection_base" in manifest and manifest["image_selection_base"] is not None and not re.fullmatch(r"[0-9a-f]{64}", str(manifest["image_selection_base"])):
        raise EvidenceError("invalid captured image selection")
    if manifest.get("package_only") and (manifest["kind"] != "package" or directory != "r" or manifest["records"]
            or not re.fullmatch(re.escape(release) + r"\.post[1-9][0-9]*", manifest["package_artifact"]["version"])):
        raise EvidenceError("invalid package-only post update")
    if manifest.get("released", False) and (manifest["kind"] != "package" or directory != "r"):
        raise EvidenceError("only release package bundles may mark a stream released")
    prefix = f"docs/release_artifacts/{release}/{directory}/"
    files = {}
    for item in manifest["files"]:
        destination = str(relative_path(item["path"]))
        if not destination.startswith(prefix) or destination in files:
            raise EvidenceError("artifact outside release directory or duplicated")
        path = local_file(root, "artifacts/" + destination)
        if path.stat().st_size != item["size"] or digest_file(path) != item["sha256"]:
            raise EvidenceError("artifact size/hash mismatch")
        files[destination] = path
    names = set()
    for record in manifest["records"] + manifest.get("failed_records", []):
        name = valid_name(record["name"], "image name")
        if name in names:
            raise EvidenceError("duplicate image record")
        names.add(name)
        if manifest["kind"] == "images" and record.get("commit") != [{
                "sha": manifest["source"]["sha"],
                "link": f"https://github.com/{manifest['source']['repository']}/commit/{manifest['source']['sha']}"}]:
            raise EvidenceError("image record source differs from bundle source")
        for key in ("sbom", "cve", "build-logs"):
            if "docs/" + record[key] not in files:
                raise EvidenceError("record references absent evidence")
        for base_key in ("base-image", "base-image-original"):
            for base in record.get(base_key, []):
                if "docs/" + base["cve"] not in files:
                    raise EvidenceError("base record references absent evidence")
        for registry in ("quay", "docker"):
            for image in record[registry]:
                valid_name(image["tag"], "image tag")
                if not re.fullmatch(r"[0-9a-f]{64}", image["sha"]):
                    raise EvidenceError("invalid image digest")
        for value in record.get("scan", {}).get("build", {}).values():
            validate_observation(value)
            for evidence in (value, value.get("last_success", {})):
                if evidence.get("report") and "docs/" + str(relative_path(evidence["report"])) not in files:
                    raise EvidenceError("scan observation references absent evidence")
    if manifest["kind"] == "images" and not names:
        raise EvidenceError("empty image evidence")
    if manifest["kind"] == "package":
        expected = manifest["package_artifact"]
        if expected.get("name") != "acc-provision" or expected.get("index") not in ("pypi", "testpypi"):
            raise EvidenceError("invalid package artifact identity")
        artifact_path = "retained/" + valid_name(expected["filename"], "package filename")
        artifact = local_file(root, artifact_path)
        if digest_file(artifact) != expected["sha256"] or artifact.stat().st_size != expected["size"]:
            raise EvidenceError("retained package differs from prepared identity")
        for package in manifest["package"]:
            if package.get("commit") != [{"sha": manifest["source"]["sha"],
                                          "link": f"https://github.com/{manifest['source']['repository']}/commit/{manifest['source']['sha']}"}]:
                raise EvidenceError("package record source differs from bundle source")
            if package["tag"] != expected["version"]:
                raise EvidenceError("package record version mismatch")
            validate_package_link(package["link"], expected["version"], expected["index"])
            if "docs/" + package["build-logs"] not in files:
                raise EvidenceError("package references absent evidence")
    for observation in manifest["observations"]:
        if not DIGEST.fullmatch(observation["digest"]):
            raise EvidenceError("invalid observed digest")
    descriptor_names = set()
    for image in manifest.get("images", []):
        valid_name(image["name"], "image name")
        if image["name"] in descriptor_names:
            raise EvidenceError("duplicate image build history")
        descriptor_names.add(image["name"])
        if not DIGEST.fullmatch(image["image_id"]):
            raise EvidenceError("invalid prepared image ID")
    if manifest["kind"] == "images" and {item["name"] for item in manifest["images"]} != {record["name"] for record in manifest["records"]}:
        raise EvidenceError("image build history does not match image records")
    retained = manifest.get("retained_files", [])
    if manifest["kind"] == "images" and retained:
        raise EvidenceError("image bundles may not contain retained package artifacts")
    if manifest["kind"] == "package" and len(retained) != 1:
        raise EvidenceError("package bundle must retain exactly one package artifact")
    for item in retained:
        parts = relative_path(item["path"]).parts
        if len(parts) != 2 or parts[0] != "retained":
            raise EvidenceError("invalid retained artifact path")
        path = local_file(root, item["path"])
        if digest_file(path) != item["sha256"] or path.stat().st_size != item["size"]:
            raise EvidenceError("retained artifact size/hash mismatch")
    return manifest, files


def allowed_image_report(release, relative, *, historical=False):
    current = {f"{release}-{kind}.txt" for kind in REPORTS}
    if historical:
        current.update(f"{release}-{kind}.txt" for kind in ("base-image-sha", "cve-base-original", "quay-cve"))
    return (relative in current | {f"{release}-publication.json"}
            or re.fullmatch(r"scans/[1-9][0-9]*-[1-9][0-9]*/cve(?:-base)?\.txt", relative) is not None)


def validate_expected_scope(args, manifest, files):
    expected = {"release_tag": args.expected_release_tag, "kind": args.expected_kind,
                "stream": args.expected_stream, "source.repository": args.expected_source_repository,
                "source.sha": args.expected_source_sha, "cicd.sha": args.expected_cicd_sha,
                "run.id": args.expected_run_id}
    for key, value in expected.items():
        current = manifest
        for part in key.split("."):
            current = current[part]
        if current != value:
            raise EvidenceError("bundle differs from trusted publisher scope: " + key)
    if args.expected_run_attempt and manifest["run"]["attempt"] != args.expected_run_attempt:
        raise EvidenceError("bundle differs from expected producer attempt")
    allowed = {valid_name(name, "expected image") for name in args.expected_images.split(",") if name}
    names = {record["name"] for record in manifest["records"] + manifest.get("failed_records", [])}
    if not names.issubset(allowed):
        raise EvidenceError("bundle contains another component's images")
    cohort = set(manifest.get("existing_images", {}).get("names", [])) if manifest.get("package_only") else names
    if manifest["kind"] in ("package", "image-refresh") and manifest["directory"] != "z" and (not allowed or cohort != allowed):
        raise EvidenceError("release package requires the complete promoted image cohort")
    if manifest["kind"] == "image-refresh":
        if not args.expected_tag_object or manifest["run"].get("tag_object") != args.expected_tag_object:
            raise EvidenceError("refresh tag object differs from trusted publisher scope")
        if args.authorization or "release_approval" in manifest:
            if not args.authorization or read_release_approval(args.authorization, manifest) != manifest.get("release_approval"):
                raise EvidenceError("image refresh requires its original frozen release authorization")
    elif args.authorization:
        raise EvidenceError("publish authorization is only used for signed image refresh")
    owners = names | ({"acc-provision"} if manifest["kind"] == "package" else set())
    failed = {record["name"] for record in manifest.get("failed_records", [])}
    failure_prefix = f"failures/{manifest['run']['id']}-{manifest['run']['attempt']}/"
    for path in files:
        parts = PurePosixPath(path).parts
        if len(parts) < 6 or parts[4] not in owners:
            raise EvidenceError("bundle writes another component's artifact directory")
        release = manifest["release_tag"]
        report = "/".join(parts[5:])
        if parts[4] == "acc-provision" and manifest["kind"] == "package":
            version = manifest["package_artifact"]["version"] if manifest.get("package_only") else release
            allowed = report == f"{version}-buildlog.txt"
        elif parts[4] in failed and report.startswith(failure_prefix):
            name = report.removeprefix(failure_prefix)
            allowed = "/" not in name and allowed_image_report(release, name)
        else:
            allowed = allowed_image_report(release, report, historical=manifest["directory"] != "z")
        if not allowed:
            raise EvidenceError("unexpected Pages report path")


def replay_guard(checkout, manifest):
    path = safe_destination(checkout, f"docs/release_artifacts/{manifest['release_tag']}/{manifest['directory']}/.ci-evidence.json")
    index = json.loads(path.read_text()) if path.exists() else {"schema_version": 1, "components": {}}
    if index.get("schema_version") != 1 or not isinstance(index.get("components"), dict):
        raise EvidenceError("invalid publication identity index")
    names = [record["name"] for record in manifest["records"]]
    if manifest["kind"] == "package":
        names.append("acc-provision")
    fingerprint = hashlib.sha256(json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    order = (int(manifest["run"]["id"]), int(manifest["run"]["attempt"]))
    keys = [manifest["kind"] + ":" + manifest["source"]["repository"] + ":" + name for name in names]
    already = bool(keys)
    for key in keys:
        prior = index["components"].get(key)
        if not prior or tuple(prior["order"]) != order:
            already = False
        # A post-release's package version determines which package is newer,
        # even when GitHub created the runs in a different order.
        if prior and tuple(prior["order"]) > order and not manifest.get("package_only"):
            return path, index, True
        if prior and tuple(prior["order"]) == order and prior["bundle_sha256"] != fingerprint:
            raise EvidenceError("producer run/attempt already has a different frozen bundle")
    if already:
        return path, index, True
    for key in keys:
        index["components"][key] = {"order": list(order), "bundle_sha256": fingerprint,
                                     "source_sha": manifest["source"]["sha"], "cicd_sha": manifest["cicd"]["sha"]}
    return path, index, False


def merge_status(data, manifest):
    data = data or {}
    if not isinstance(data, dict) or not isinstance(data.setdefault("releases", []), list):
        raise EvidenceError("invalid status release schema")
    release = next((item for item in data["releases"] if item.get("release_tag") == manifest["release_tag"]), None)
    if release is None:
        release = {"release_tag": manifest["release_tag"], "release_streams": []}
        data["releases"].append(release)
    targets = (manifest["stream"],) if manifest["kind"] == "image-refresh" or manifest.get("package_only") else (manifest["release_tag"] + ".z", manifest["release_tag"], manifest["stream"])
    for name in targets:
        if not any(item.get("release_name") == name for item in release["release_streams"]):
            stream = {"release_name": name, "last_updated": manifest["prepared_at"],
                      "container_images": [], "acc_provision": []}
            if name == manifest["release_tag"]:
                stream["released"] = False
            release["release_streams"].append(stream)
    stream = next(item for item in release["release_streams"] if item["release_name"] == manifest["stream"])
    before = copy.deepcopy(stream)
    before.pop("last_updated", None)
    for record in manifest["records"]:
        old = next((item for item in stream["container_images"] if item.get("name") == record["name"]), None)
        if old is None:
            stream["container_images"].append(copy.deepcopy(record))
        else:
            # Preserve extension fields from concurrent components and maintainers.
            incoming = copy.deepcopy(record)
            if "scan" in incoming:
                scans = copy.deepcopy(old.get("scan", {}))
                for namespace, targets in incoming["scan"].items():
                    prior = scans.get(namespace, {})
                    for target, value in targets.items():
                        previous_observation = prior.get(target, {})
                        if value.get("state") != "ok":
                            last_success = previous_observation.get("last_success")
                            if last_success:
                                value["last_success"] = copy.deepcopy(last_success)
                    scans[namespace] = targets
                incoming["scan"] = scans
            if incoming.get("scan", {}).get("build", {}).get("image", {}).get("state") != "ok":
                old.pop("severity", None)
            for field in ("cve_error", "severity_link"):
                old.pop(field, None)
            old.update(incoming)
    if manifest["kind"] in ("package", "image-refresh"):
        if manifest["records"]:
            # A release/RC promotion selects a complete z cohort. Components
            # removed from that cohort must not survive from an older release.
            names = [record["name"] for record in manifest["records"]]
            stream["container_images"] = [next(item for item in stream["container_images"] if item["name"] == name)
                                           for name in names]
        if manifest["kind"] == "package":
            stream["acc_provision"] = copy.deepcopy(manifest["package"])
            if manifest.get("released") and not manifest.get("package_only"):
                stream["released"] = True
    after = copy.deepcopy(stream)
    after.pop("last_updated", None)
    if after != before:
        stream["last_updated"] = max(stream.get("last_updated", ""), manifest["prepared_at"])
    return data


def safe_destination(checkout, relative):
    relative_path(relative)
    target = checkout / relative
    current = checkout
    for part in PurePosixPath(relative).parts:
        current /= part
        if current.is_symlink():
            raise EvidenceError("status checkout contains symlink destination")
    if not target.resolve().is_relative_to(checkout.resolve()):
        raise EvidenceError("destination escapes checkout")
    return target


def check_refresh_tag(manifest, git, env, cwd):
    producer = manifest["run"]
    ref = "refs/tags/" + producer["trigger_tag"]
    peeled = ref + "^{}"
    try:
        refs = run(git + ["ls-remote", "--exit-code",
                          "https://github.com/noironetworks/acc-provision.git", ref, peeled],
                   env=env, cwd=cwd)
    except (EvidenceError, OSError) as error:
        raise EvidenceError("cannot verify the current ACC image refresh tag") from error
    expected = {ref: producer["tag_object"], peeled: manifest["source"]["sha"]}
    actual = {parts[1]: parts[0] for line in refs.splitlines() if len(parts := line.split()) == 2}
    if actual != expected:
        raise EvidenceError("ACC image refresh tag or source changed after authorization")


def publish(args):
    # Full validation precedes even clone; failed bundles cannot write Git state.
    manifest, files = validate_bundle(args.bundle)
    validate_expected_scope(args, manifest, files)
    receipt = validate_package_receipt(manifest, args.receipt) if manifest["kind"] == "package" else None
    repository = args.repository
    if repository.startswith("https://"):
        if not re.fullmatch(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?", repository):
            raise EvidenceError("status remote must be an approved GitHub HTTPS repository")
    elif not Path(repository).is_absolute() or not Path(repository).is_dir():
        raise EvidenceError("status remote must use HTTPS or an explicit local bare repository")
    elif run(["git", "--git-dir", repository, "rev-parse", "--is-bare-repository"], env=clean_environment()).strip() != "true":
        raise EvidenceError("local status remote must be bare")
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._/-]*", args.branch) or ".." in args.branch:
        raise EvidenceError("invalid status branch")
    image_guard = None
    official_status = repository.lower().removesuffix(".git") == "https://github.com/noironetworks/cicd-status"
    signed_refresh = manifest["kind"] == "image-refresh" and official_status
    if signed_refresh and (manifest["source"]["repository"] != "noironetworks/acc-provision"
                           or "release_approval" not in manifest):
        raise EvidenceError("production image refresh requires signed ACC release authorization")
    if manifest["kind"] == "images" and official_status:
        workflows = {"noironetworks/aci-containers": "aci-containers-images.yml",
                     "noironetworks/opflex": "opflex-images.yml"}
        source, producer = manifest["source"], manifest["run"]
        image_guard = PublicationGuard()
        if (not image_guard.token or image_guard.workflow != workflows.get(source["repository"])
                or image_guard.repository != source["repository"] or image_guard.source != source["sha"]
                or image_guard.run_id != producer["id"] or image_guard.tag != producer["trigger_tag"]
                or int(image_guard.attempt) < int(producer["attempt"])):
            raise EvidenceError("production image status requires the current producer's GitHub Actions job")
    with tempfile.TemporaryDirectory(prefix="ci-status-") as temporary:
        temporary = Path(temporary)
        # Freeze the verified bytes in private storage. A caller may replace its
        # downloaded artifact directory while Git retries are still in progress.
        frozen = temporary / "bundle"
        frozen.mkdir()
        (frozen / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
        for destination, source in files.items():
            target = frozen / "artifacts" / destination
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source, target)
        for item in manifest.get("retained_files", []):
            target = frozen / item["path"]
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(local_file(args.bundle, item["path"]), target)
        manifest, files = validate_bundle(frozen)
        helper = temporary / "askpass.sh"
        helper.write_text('#!/bin/sh\ncase "$1" in\n*Username*) printf "%s\\n" x-access-token;;\n'
                          '*Password*) printf "%s\\n" "${TRAVIS_TAGGER:?}";;\n*) exit 1;;\nesac\n')
        helper.chmod(0o700)
        env = {key: value for key, value in clean_environment().items() if not key.startswith("GIT_")}
        if os.environ.get("TRAVIS_TAGGER"):
            env["TRAVIS_TAGGER"] = os.environ["TRAVIS_TAGGER"]
        env.update(GIT_ASKPASS=str(helper), GIT_TERMINAL_PROMPT="0",
                   GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_GLOBAL=os.devnull, GIT_ALLOW_PROTOCOL="https:file")
        # Use no inherited credential helpers and no ambient extra HTTP headers.
        git = ["git", "-c", "credential.helper=", "-c", "http.extraHeader=", "-c", "core.hooksPath=" + os.devnull]
        read_env = {key: value for key, value in env.items() if key not in ("GIT_ASKPASS", "TRAVIS_TAGGER")}
        read_env["GIT_ALLOW_PROTOCOL"] = "https"
        read_env["GIT_CEILING_DIRECTORIES"] = str(temporary.parent)
        for attempt in range(1, 4):
            checkout = temporary / f"attempt-{attempt}"
            run(git + ["clone", "--quiet", "--single-branch", "--branch", args.branch,
                       "--", repository, str(checkout)], env=env)
            original = run(git + ["rev-parse", "HEAD"], cwd=checkout, env=env).strip()
            status = safe_destination(checkout, "docs/release_artifacts/releases.yaml")
            status.parent.mkdir(parents=True, exist_ok=True)
            previous = yaml.safe_load(status.read_text(encoding="utf-8")) if status.exists() else None
            identity_path, identity_index, stale = replay_guard(checkout, manifest)
            if stale:
                print("A newer producer run already published these components")
                return
            guard_current_state(checkout, previous, manifest, receipt, identity_index)
            updated = merge_status(copy.deepcopy(previous), manifest)
            if updated != previous:
                status.write_text(yaml.safe_dump(updated, sort_keys=False), encoding="utf-8")
            for destination, source in files.items():
                target = safe_destination(checkout, destination)
                target.parent.mkdir(parents=True, exist_ok=True)
                if "/scans/" in destination and target.exists() and digest_file(target) != digest_file(source):
                    raise EvidenceError("a run's immutable scan evidence already exists with different bytes")
                shutil.copyfile(source, target)
            identity_path.parent.mkdir(parents=True, exist_ok=True)
            identity_path.write_text(json.dumps(identity_index, sort_keys=True, indent=2) + "\n")
            run(git + ["add", "--", "docs/release_artifacts"], cwd=checkout, env=env)
            changed = run(git + ["diff", "--cached", "--name-only"], cwd=checkout, env=env)
            if not changed.strip():
                print("CICD status already contains this evidence")
                return
            message = f"{manifest['stream']}-{manifest['source']['repository'].split('/')[-1]}-{manifest['run']['id']}"
            message += f"\n\nCommit: {manifest['source']['sha']}"
            message += f"\nCICD: {manifest['cicd']['sha']}"
            message += f"\nRun: https://github.com/{manifest['source']['repository']}/actions/runs/{manifest['run']['id']}"
            for image in manifest.get("images", []):
                # Match legacy ImageId history lookup on package promotion.
                message += "\nImage: " + image["name"] + "\nImageId: " + image["image_id"]
            run(git + ["-c", "user.name=travis-tagger", "-c", "user.email=test@cisco.com",
                       "commit", "--quiet", "-m", message], cwd=checkout, env=env)
            if image_guard:
                try:
                    image_guard.check()
                except (OSError, ValueError, KeyError, TypeError, AttributeError, subprocess.SubprocessError) as error:
                    raise EvidenceError("image status requires a verified current release tag and run") from error
            if signed_refresh:
                check_refresh_tag(manifest, git, read_env, temporary)
            try:
                run(git + ["push", "origin", f"HEAD:refs/heads/{args.branch}"], cwd=checkout, env=env)
                print("Published CICD status evidence")
                return
            except EvidenceError:
                remote = run(git + ["ls-remote", "origin", "refs/heads/" + args.branch], cwd=checkout, env=env).split()
                if not remote or remote[0] == original or attempt == 3:
                    raise
                print(f"CICD status advanced concurrently; reapplying evidence ({attempt}/3)", file=sys.stderr)
    raise EvidenceError("CICD status publication exhausted retries")


def validate_package_receipt(manifest, path):
    if not path:
        raise EvidenceError("package status publication requires --receipt")
    source = Path(path)
    if source.is_symlink() or not source.is_file():
        raise EvidenceError("upload receipt must be a regular file")
    receipt = json.loads(source.read_text(encoding="utf-8"))
    if receipt.get("schema_version") != 1 or receipt.get("verified") is not True:
        raise EvidenceError("upload receipt must prove verified artifact identity")
    expected = manifest["package_artifact"]
    if not isinstance(receipt.get("package"), dict):
        raise EvidenceError("upload receipt is missing package identity")
    for key in ("name", "version", "index", "filename", "sha256", "size"):
        if receipt["package"].get(key) != expected[key]:
            raise EvidenceError("upload receipt package identity mismatch: " + key)
    root = "https://pypi.org" if expected["index"] == "pypi" else "https://test.pypi.org"
    if receipt.get("index") != root:
        raise EvidenceError("upload receipt index mismatch")
    if receipt.get("source_sha") != manifest["source"]["sha"] or receipt.get("cicd_commit") != manifest["cicd"]["sha"]:
        raise EvidenceError("upload receipt source/CICD identity mismatch")
    if expected["index"] == "pypi":
        approval = manifest.get("release_approval", {})
        if receipt.get("tag") != manifest["run"]["trigger_tag"] or not SHA.fullmatch(receipt.get("tag_object", "")):
            raise EvidenceError("production receipt tag identity mismatch")
        if (not re.fullmatch(r"[0-9a-f]{64}", receipt.get("input_lock_sha256", ""))
                or any(receipt.get(key) != approval.get(key) for key in ("tag_object", "input_lock_sha256", "status_image_digests"))):
            raise EvidenceError("production receipt differs from the prepared release approval")
        if not manifest.get("package_only"):
            check_status_image_digests(manifest["records"], approval)

    return receipt


def validate_package_link(value, version, index):
    host = "pypi.org" if index == "pypi" else "test.pypi.org"
    expected = f"https://{host}/project/acc-provision/{version}/#files"
    if value != expected:
        raise EvidenceError("package index link is not the canonical name/version link")


def parser():
    root = argparse.ArgumentParser(description=__doc__)
    sub = root.add_subparsers(dest="command", required=True)
    for command in ("prepare-images", "prepare-package", "prepare-image-refresh"):
        child = sub.add_parser(command)
        child.add_argument("--bundle", required=True)
        child.add_argument("--run-number", default=os.environ.get("GITHUB_RUN_NUMBER") or os.environ.get("TRAVIS_BUILD_NUMBER"))
        child.add_argument("--run-attempt", default=os.environ.get("GITHUB_RUN_ATTEMPT", "1"))
        for flag, env in (("release-tag", "RELEASE_TAG"), ("source-repository", "TRAVIS_REPO_SLUG"),
                          ("source-sha", "TRAVIS_COMMIT"), ("run-id", "TRAVIS_BUILD_NUMBER"),
                          ("run-url", "TRAVIS_JOB_WEB_URL"), ("trigger-tag", "TRAVIS_TAG"),
                          ("upstream-id", "UPSTREAM_ID")):
            child.add_argument("--" + flag, default=os.environ.get(env), required=not bool(os.environ.get(env)))
        if command == "prepare-images":
            child.add_argument("--metadata", required=True)
            child.add_argument("--expected-build-base-digest")
            child.add_argument("--expected-images", help="require this exact cohort after a successful build")
            child.set_defaults(func=prepare_images)
        elif command == "prepare-image-refresh":
            child.add_argument("--mode", choices=("release", "rc"), required=True)
            child.add_argument("--rc-number")
            child.add_argument("--status-checkout", required=True)
            child.add_argument("--expected-images", required=True)
            child.add_argument("--tag-object")
            child.add_argument("--authorization", help="frozen signed release approval for an automatic refresh")
            child.set_defaults(func=prepare_image_refresh)
        else:
            child.add_argument("--artifact", required=True)
            child.add_argument("--mode", choices=("z", "release", "rc"), required=True)
            child.add_argument("--version", required=True)
            child.add_argument("--registry", required=True)
            child.add_argument("--rc-number")
            child.add_argument("--status-checkout")
            child.add_argument("--build-log")
            child.add_argument("--authorization", help="verified signed release approval for PyPI status")
            child.set_defaults(func=prepare_package)
    child = sub.add_parser("publish")
    child.add_argument("--bundle", required=True)
    child.add_argument("--repository", required=True)
    child.add_argument("--branch", required=True)
    child.add_argument("--receipt", help="verified upload receipt, required for package bundles")
    child.add_argument("--authorization", help="original signed release approval for an approved refresh bundle")
    for flag in ("release-tag", "kind", "stream", "source-repository", "source-sha", "cicd-sha", "run-id", "images"):
        child.add_argument("--expected-" + flag, required=True)
    child.add_argument("--expected-run-attempt")
    child.add_argument("--expected-tag-object")
    child.set_defaults(func=publish)
    child = sub.add_parser("package-status-route")
    for flag in ("status-checkout", "release-tag", "index", "version", "output"):
        child.add_argument("--" + flag, required=True)
    child.add_argument("--mode", choices=("z", "release", "rc"), required=True)
    child.add_argument("--rc-number")
    child.add_argument("--receipt")
    child.set_defaults(func=package_status_route)
    return root


def main():
    try:
        args = parser().parse_args()
        args.func(args)
        return 0
    except (EvidenceError, OSError, ValueError, KeyError, TypeError, StopIteration, yaml.YAMLError) as exc:
        print(f"Evidence error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
