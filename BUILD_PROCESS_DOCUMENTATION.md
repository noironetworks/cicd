# ACI Containers build and release process

This guide describes the proposed GitHub Actions process for the default
branches. Review the changes and qualify production authorization and
destinations before activation. MMR has its own release inputs and will be
reviewed separately.

## Repository responsibilities and review order

| Order | Repository | Base | Responsibility |
| --- | --- | --- | --- |
| 1 | [CICD](https://github.com/noironetworks/cicd) | `main` | Build helpers, release policy, evidence writer and this guide |
| 2 | [OpFlex](https://github.com/noironetworks/opflex) | `master` | Build-base digest, intermediate build image and runtime image |
| 3 | [ACI Containers](https://github.com/noironetworks/aci-containers) | `master` | Eight runtime images using the verified OpFlex build base to produce the iptables input |
| 4 | [ACC Provision](https://github.com/noironetworks/acc-provision) | `master` | ACC package with embedded `acikubectl`, image selection and release status |

Inspect the shared contracts first, then the build-base producer, its ACI
consumer and finally the package's image and publication inputs. ACI and
OpFlex runtime builds can run in parallel once their approved base is
available. Each product workflow pins a full CICD commit SHA.

Jenkins creates the Git tags. GitHub Actions validates them and runs the
builds. The shared scripts live under `travis/`. The default-branch product
workflows retire Travis release execution. The `aci-containers-operator`
image is produced by ACI Containers. The separate ACC Provision Operator
repository is retired.

[Production release status](https://github.com/noironetworks/cicd-status)
holds release records and reports. Coordinate its renderer and scheduled CVE
refresher separately from these four PRs. The workflow fallback for
`SKIP_CICD_STATUS` is `true`. OpFlex and ACI currently set it to `false` at
repository scope. Keep Jenkins tag creation paused through the cutover.
Verify the status consumers and permissions before enabling release triggers.

## Release inputs

| Input | Source |
| --- | --- |
| Release line and version | Jenkins tagger, product `SOURCE_BRANCH`, and `RELEASE_TAG` in CICD `travis/globals.sh` |
| Shared helper | Exact `CICD_COMMIT` in each workflow |
| Upstream image ID | Coordinated `UPSTREAM_ID` in all three product repositories |
| ACI iptables build input | Approved OpFlex base manifest digest (`MASTER_OPFLEX_BASE_DIGEST` for master) |
| Python version and image references | ACC `provision/setup.py` and `provision/acc_provision/versions.yaml` |
| Production ACC inputs | ACC `ci/release-inputs.json`, release policy and approved signing key |

Use the same upstream ID for a release's full image cohort. The current
product repository value is `81c2369`. Preserve the selected release
line's inputs when changing versions. ACC's production input lock records the
selected image producer commits, helper revision, manifest digests and
dependencies. It can record a distinct approved source for the embedded CLI
when a package-only update needs it. The full Git commit and image digest are
recorded independently of the image tag.

Use `python3 travis/create_release_lock.py --help` to build a reviewable lock
from retained image bundles. Review and commit it in ACC before creating the
production package tag. Production authorization checks the tag signature,
the locked inputs, the canonical tag object, and the required checks on the
selected commits. For a package-only CLI change, both the image producer
commit and the separate CLI commit must pass their required checks. GitHub
actor names are recorded for provenance.

## Tags and destinations

In the following table, `R` is a four-part release version, `U` is
`UPSTREAM_ID`, and `N` is a positive sequence number.

| Intent | Git tag | Result |
| --- | --- | --- |
| OpFlex base only | `R-opflex-build-base` | Publish the base and retain its manifest digest |
| OpFlex runtime and ACI images | `R` in the image repositories | Build against the approved base digest and publish image evidence |
| ACC rolling preview | `R` in ACC, with the TestPyPI release instruction | Publish `R.dev<run_number>` to TestPyPI using `R.U.z` images |
| ACC RC | `RrcN` | Publish `RrcN` to PyPI using approved `R.U.rcN` aliases. Status stream is `R.rcN` |
| ACC stable | `R` in ACC, with the PyPI release instruction | Publish `R` to PyPI using approved `R.U` aliases |
| ACC package-only update | `R.postN` | Publish a new PyPI version while preserving the selected stable image cohort. Status stream is `R` |

The existing signed-production release procedure remains the authority for
RC, stable and post packages. Isolated rehearsals keep the version and image
semantics of each stream while directing every package to TestPyPI.

The image workflows publish `R.U.MMDDYY.<run_number>` and `R.U.z` to the
configured Quay and Docker Hub destinations. The date comes from the
annotated Git tag in UTC, so a retry keeps the same dated tag. The build also
publishes `R.U` in noirolabs, which hosts the OpFlex build base and
intermediate image.
Publishing plain or RC aliases to consumer registries requires the approved
promotion procedure. The ACC evidence and refresh helpers read the existing
consumer aliases and verify their digests. Confirm the owner and procedure
for that promotion before activation.

The publisher checks that the annotated source tag and Actions run are
current before registry writes. It verifies each exact registry manifest
and its image ID. It publishes the dated tags first and moves the downstream
noirolabs `.z` alias last. A failed publish can leave verified destinations
from the beginning of the sequence. A retry may reuse an existing dated
single-image manifest after verifying its image identity. A different image
requires a fresh run. Pin the intended inputs by digest.

## Validation, publication and status

- Product PR workflows run unit tests and policy fixtures. Check that the
  intended source commit satisfies the required checks before starting a
  release.
- ACI and OpFlex bind the actual build input to the approved OpFlex base
  manifest digest. Their receipts preserve source, helper and image identity.
- Scanner tools use pinned versions. Under advisory policy, the evidence
  distinguishes an unavailable scan from a successful scan with zero findings.
  Verify the renderer and scheduled refresher understand those states before
  enabling advisory producers.
- Producers use `CI_EVIDENCE_MODE=prepared-v1` and retain per-image digests,
  reports and logs. The separate status job downloads the original producer
  attempt's bundle and has the status-write credential. Retry that job for
  status failures after the image build succeeded. The writer rechecks the
  tag and run before each status push and uses bounded conflict retries.
- ACC builds one immutable archive and records its SHA-256 in the retained
  manifest. The uploader issues a verified receipt after reading the matching
  filename and hash from the selected index. Publish package status only from
  that receipt. The signed input lock binds both registries' digests to the
  image cohort recorded in production package status. TestPyPI and PyPI
  credentials stay in ACC's publishing jobs.

The tag-triggered ACC workflow attempts the requested package publication.
For RC or stable, a verified redundant upload or a confirmed package filename
or hash conflict can lead to an image-status refresh when status already
records the same version and package index. The refresh rechecks release
authority and compares the existing aliases with the signed image digests.
The status writer preserves the
selected package, its provenance and release state. A package-only post
always requires a verified receipt. It preserves the stable image files and
can record the package after an advisory scan refresh when the image
selection and build evidence agree. A lower post version cannot replace a
higher one. The upload outcome remains visible. The shared
`prepare-image-refresh` operation is also exercised in isolation. A manual
`workflow_dispatch` entrypoint for that operation in the normal production
caller remains follow-up work.

For production image status repair, retry the status job on the current
producer run. It uses the original evidence and rechecks freshness before
writing. For ACC, retry only the failed upload or status job so it can reuse
the original archive and receipt. Save these artifacts before their retention
window closes.

## Isolated rehearsal and recovery

The December 1, 2026 rehearsal used `0.0.20261201.2`, upstream ID `81c2369`, scoped
fork workflows and isolated destinations. It verified 42 Quay aliases with
matching manifest digests and exact six-hour expiry, nine image digests per
stream, TestPyPI package bytes, and all 183 linked reports on the test status
site. The hosted jobs used the test-specific CICD helper `508cdc5`; the
production candidate excludes the test-fork workflow and destination wiring.

| Stage | Evidence |
| --- | --- |
| OpFlex base | [Build and digest receipt](https://github.com/anmol372/opflex/actions/runs/46756468595) |
| OpFlex runtime | [Build and image receipts](https://github.com/anmol372/opflex/actions/runs/46763556255) |
| ACI runtime | [Build and image receipts](https://github.com/anmol372/aci-containers/actions/runs/46763563202) |
| ACC preview | [Verified retry](https://github.com/anmol372/acc-provision/actions/runs/46768369756/attempts/2) and [preview status](https://noironetworks.github.io/test-cicd-status/release.html?release=0.0.20261201.2.z) |
| ACC RC | [Verified retry](https://github.com/anmol372/acc-provision/actions/runs/46756351936/attempts/3) and [RC status](https://noironetworks.github.io/test-cicd-status/release.html?release=0.0.20261201.2.rc1) |
| ACC stable | [Verified retry](https://github.com/anmol372/acc-provision/actions/runs/46756358701/attempts/3) and [stable status](https://noironetworks.github.io/test-cicd-status/release.html?release=0.0.20261201.2) |
| Status and Pages | [Isolated evidence tree](https://github.com/noironetworks/test-cicd-status/commit/effcc512c8d9d4662daeafc1eeddf41dd3e99760) and [Pages deployment](https://github.com/noironetworks/test-cicd-status/actions/runs/46771263082) |
| Stale image retry | [Newer personal Quay publication](https://github.com/anmol372/opflex/actions/runs/46810337178/attempts/1) and [older attempt rejected before registry login](https://github.com/anmol372/opflex/actions/runs/46810263006/attempts/2) |
| ACC package-only retry | [Receipt withheld after TestPyPI upload](https://github.com/anmol372/acc-provision/actions/runs/46810263375/attempts/1), [failed-job recovery](https://github.com/anmol372/acc-provision/actions/runs/46810263375/attempts/2) and [package-only status commit](https://github.com/noironetworks/test-cicd-status/commit/a37ea80d245abc693268b64ee1c85e7069cf2483) |
| ACC retry after an advisory scan refresh | [Failed-job recovery on `.post2`](https://github.com/anmol372/acc-provision/actions/runs/46811219393/attempts/2) and [scan-preserving status commit](https://github.com/noironetworks/test-cicd-status/commit/46b959e1ff91d62761a5817818b63c9284b91e9c) |

TestPyPI accepted the uploads before the corresponding release metadata was
visible. The initial jobs did not publish package status while verification
was pending. After confirming the original archive's filename and SHA-256 in
the index, retry only the failed publication job with its retained archive.
The retries found the identical published bytes and wrote the status without
a second upload. A different filename or digest is a failed verification.
If the index has no matching artifact, keep the package status unpublished.
In the package-only rehearsal, the retry used the original archive without
an upload credential. The status commit preserved all nine image records
and their reports. The image retry rehearsal used the same Git tag and
source commit for two runs. The rejected older attempt left the newer
personal Quay alias and its expiry intact.

A test Quay alias may expire before the reports go out of retention. Use
the recorded manifest digests and receipts for review. This rehearsal covers
test registry and package publication, exact-byte recovery and test status
writes. Production signing and credential bindings, Quay and Docker Hub
promotion, production status access and Jenkins settings still need separate
qualification. Verify them before any production activation or MMR port.
