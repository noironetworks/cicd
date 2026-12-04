"""Resolve the registry manifest selected by a tag."""
import json
import re

DIGEST = re.compile(r"sha256:[0-9a-f]{64}\Z")


def repository_of(reference):
    repository = reference.split("@", 1)[0]
    if ":" in repository.rsplit("/", 1)[-1]:
        repository = repository.rsplit(":", 1)[0]
    return repository


def registry_manifest_args(reference):
    return ["docker", "buildx", "imagetools", "inspect", "--format", "{{json .Manifest}}", reference]


def manifest_digest(raw, reference, *, single_image=False):
    manifest = json.loads(raw)
    digest = manifest.get("digest") if isinstance(manifest, dict) else None
    if not DIGEST.fullmatch(digest or ""):
        raise ValueError("registry returned an invalid manifest digest for " + reference)
    if single_image and ("manifests" in manifest or manifest.get("mediaType") in (
            "application/vnd.oci.image.index.v1+json",
            "application/vnd.docker.distribution.manifest.list.v2+json")):
        raise ValueError("dated publication requires a single-image manifest for " + reference)
    return digest
