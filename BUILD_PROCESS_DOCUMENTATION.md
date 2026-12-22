# ACI Containers build and release process

This guide describes the proposed GitHub Actions release process for
`main`/`master` and `mmr-6.1.1`. The implementation PRs were open when
checked on December 8, 2026. Hosted test runs used isolated destinations.
Production activation requires a separate cutover.

## Review and merge order

Review the default-branch stack first. Apply any shared review fixes to the MMR
stack, preserving each release line's versions, source branch and CICD branch.

| Order | Repository | Default branch PR | MMR PR |
|---|---|---|---|
| 1 | CICD | [#97](https://github.com/noironetworks/cicd/pull/97) | [#98](https://github.com/noironetworks/cicd/pull/98) |
| 2 | OpFlex | [#706](https://github.com/noironetworks/opflex/pull/706) | [#707](https://github.com/noironetworks/opflex/pull/707) |
| 3 | ACI Containers | [#1817](https://github.com/noironetworks/aci-containers/pull/1817) | [#1818](https://github.com/noironetworks/aci-containers/pull/1818) |
| 4 | ACC Provision | [#1474](https://github.com/noironetworks/acc-provision/pull/1474) | [#1475](https://github.com/noironetworks/acc-provision/pull/1475) |

The default product workflows resolve the latest commit on CICD `main`.
The MMR port is separate and uses CICD `mmr-6.1.1` as its helper branch. Each
default workflow resolves `main` once in the job that first selects the helper
and passes the resulting SHA to downstream jobs. The helper's
`RELEASE_TAG` must match the base release from the product tag. Merge the
shared tooling to the matching CICD branch before activating the callers.

## Jenkins and Travis compared with GitHub Actions

| Step | Earlier release flow | GitHub Actions default branch |
|---|---|---|
| Routine commit | Jenkins tag jobs poll SCM and tag new source. Travis builds on the tag push. | Jenkins retains the SCM trigger and product tag. Actions checks the tag and builds on the push. |
| Shared script fix | CICD held the shared build logic. | CICD remains the shared source. A compatible fix merged to the matching CICD branch is picked up by the next run without changing callers. |
| Release bump | Noiro pauses tagging, coordinates the version bump and rebuild, then resumes continuous tagging. A separate workflow waited for the Travis OpFlex base build before pushing the numeric OpFlex tag. | Keep the manual release-bump sequence. While runtime tagging is paused, verify the matching CICD branch is ready, run the standalone OpFlex base build, and set the verified digest for both image callers. Confirm the first numeric OpFlex tag when resuming. |
| Preview, RC and stable | Preview used TestPyPI. RC and stable used the corresponding consumer image aliases. | Preserve those routes. Verify consumer aliases before signed ACC publication. Image-only refresh preserves the published ACC package and updates image status from the existing aliases. |
| Retry | Retrying could repeat build, upload and status work. | Retry only the failed stage where possible. Reuse retained evidence, the original package bytes and the verified receipt. |

## Release inputs and ownership

Jenkins creates the annotated release tags. GitHub Actions validates the
selected source and tags, runs tests, builds and publishes. The shared scripts
live under `travis/` for historical compatibility. The migration retires the
product Travis publication paths. Keep Travis release jobs disabled and verify
that the Jenkins tagger remains the intended tag producer.

| Input | Update or verify |
|---|---|
| Release version | CICD `travis/globals.sh` and the Jenkins tagger's matching release settings |
| Source branch | Product workflow `SOURCE_BRANCH`; the candidates default to their own release line |
| Shared helper | Default callers resolve CICD `main`. The separate MMR port uses CICD `mmr-6.1.1`. |
| Image suffix | Coordinate `UPSTREAM_ID` across image workflows and ACC image references |
| OpFlex build base | Verify the digest and effective settings for the selected line; default callers use `MASTER_OPFLEX_BASE_DIGEST`, and MMR ACI uses `MMR611_OPFLEX_BASE_DIGEST` |
| ACC package and image versions | `provision/setup.py` and `provision/acc_provision/versions.yaml` |
| Signed production inputs | Commit the reviewed ACC release-input lock before tagging; retain the existing authorized signing policy |

Product PRs run unit and policy checks. Release jobs run in tag context and
validate the tag and source. Before a production ACC upload, the workflow checks
the authorized signature, the locked package, CLI and image inputs, the selected
source's tests, and the observed consumer image digests. Review approvals and the
existing production signing authority are separate controls.

Source validation captures the product tag identity and relevant workflow
inputs. The default image callers pass the captured `UPSTREAM_ID`, approved
base digest and CICD SHA to downstream jobs. ACC retains its approved inputs,
archive and producer attempt for recovery. A downstream retry reuses those outputs when the job that selected the helper
is reused. Rerunning helper selection, including a full workflow rerun,
resolves the current CICD branch head. Separate product runs can select
different SHAs if CICD advances between them.

For a signed ACC release, the selected helper and image evidence must still
match the signed input lock. If the branch advances and the inputs no longer
match, the workflow stops. Coordinate helper changes with image preparation
and signed ACC release approval.

## Image build and publication

| Trigger | Default branch | MMR candidate |
|---|---|---|
| `R-opflex-build-base` on OpFlex | Build and publish only the build base | Build and publish only the build base |
| Numeric `R` on OpFlex | Build runtime and the intermediate build image using an approved existing base digest | Build the base, then use the digest produced by that run for the intermediate and runtime images |
| Numeric `R` on ACI | Build eight ACI images using the approved base digest | Same, with the MMR digest setting |

The runtime cohort is OpFlex plus ACI controller, host, host-ovscni, operator,
webhook, certmanager, cnideploy and Open vSwitch. The retired ACC Provision
operator is separate from the supported ACI Containers operator.
`opflex-build-base` is a build dependency and `opflex-build` is intermediate.

For a release `R` and image suffix `U`, the builds publish dated and `.z`
tags. The upstream noirolabs registry also gets the plain `R.U` tag.
Dated tags publish first and the upstream noirolabs `.z` is updated last,
after digest checks. A failed push can leave earlier destinations populated.
Use the receipts to see which writes completed before deciding whether to retry.
The intermediate `opflex-build` stays in noirolabs.

For the default branch, run the standalone OpFlex base build, verify its
publication receipt and read the manifest digest back from the registry.
Record the approved digest and configure `MASTER_OPFLEX_BASE_DIGEST` for
both OpFlex and ACI before tagging their runtime builds. For MMR, the numeric
OpFlex run passes its own verified base digest to runtime. Configure
`MMR611_OPFLEX_BASE_DIGEST` in ACI with the approved MMR digest. Use the
full `sha256:…` value from the receipt and registry readback.

The RC alias `R.U.rcN` and stable consumer alias `R.U` must already resolve to
the approved digests on the consumer registries before ACC publication.
Consumer promotion is a separate owner-operated step.

On MMR, both OpFlex base triggers share the same per-release ownership check.
A superseded run cannot regain alias ownership by retrying. GitHub retries
created before the fix still execute their original workflow.

## ACC packages and recovery

| Stream or operation | Package version and destination | Image behavior |
|---|---|---|
| Rolling `.z` preview | `R.dev<run_number>` on TestPyPI | Use `.z` aliases |
| RC, tag `RrcN` | `RrcN` on production PyPI | Use existing RC consumer aliases |
| Stable, tag `R` | `R` on production PyPI | Use existing stable consumer aliases |
| Package-only update, tag `R.postN` | A new `R.postN` version on production PyPI | Reuse the approved runtime cohort |
| Image-only status refresh | Keep the selected published package | Read existing RC or stable aliases and update status |

The hosted rehearsal routes all three package streams to TestPyPI and keeps
their respective version formats and image selections. The proposed ACC
workflows use tag-driven package publication. The RC/stable status route can
retain an existing package when the verified inputs support an image-only
refresh. The publisher verifies that the canonical ACC tag still points to
the signed tag object and source commit before every production refresh push,
including a retry after a status branch conflict.

Package build, upload and status publication handle separate responsibilities.
An upload must reconcile the exact filename and hash with the package index.
A status-only retry uses the retained archive evidence and verified receipt
from the original producer attempt. Existing versions are immutable. Use a
new version for different package bytes. Use a separate image-status refresh
when the package stays the same. A failed package upload cannot be represented
as a new package in status. The candidate workflows request 14 days of
artifact retention. Archive the evidence needed for any recovery expected
after that window.

## Status, scans and evidence

Image preparation records producer identities, the consumed base digest,
publication receipts and per-image reports. It runs without the status-write
credential. The publisher validates retained evidence and merges only the
scoped status update with bounded fresh-clone retries. A retry of the full image
job rebuilds and republishes. A status-only retry uses retained evidence.

Default-branch image workflows use `SKIP_CICD_STATUS` and default to skipping
status. MMR image candidates enable status by default. ACC has a separate status
job and does not inherit the image skip setting. Its normal status target is
production even for a TestPyPI package, so rehearsal adapters explicitly set
both the test repository and branch.

Scans are advisory in the consolidated image candidates. Keep scan failure or
absence explicit and preserve prior successful observations with their own
provenance. Verify the portal and scheduled CVE refresher before enabling these
writers. Runtime build failures, registry digest mismatches and failed status
writes still surface as workflow failures.

## Hosted rehearsal evidence

The December 3, 2026 MMR rehearsal used release `0.0.20261203.31` and image
suffix `81c2369`. Fork workflows built the reviewed MMR source with test-only
adapters. All 42 personal Quay tags had six-hour expiry and matched the
observed registry digests. Both OpFlex runtime and ACI used the verified base
digest. Release pages persist after the disposable tags expire.
[OpFlex base](https://github.com/anmol372/opflex/actions/runs/47244810952) ·
[OpFlex runtime](https://github.com/anmol372/opflex/actions/runs/47248990248) ·
[ACI images](https://github.com/anmol372/aci-containers/actions/runs/47248897558)

| Stream | Verified TestPyPI archive | Live test status |
|---|---|---|
| `.z` | [0.0.20261203.31.dev18](https://test.pypi.org/project/acc-provision/0.0.20261203.31.dev18/) | [.z](https://noironetworks.github.io/test-cicd-status/release.html?release=0.0.20261203.31.z) |
| RC1 | [0.0.20261203.31rc1](https://test.pypi.org/project/acc-provision/0.0.20261203.31rc1/) | [RC1](https://noironetworks.github.io/test-cicd-status/release.html?release=0.0.20261203.31.rc1) |
| Stable | [0.0.20261203.31](https://test.pypi.org/project/acc-provision/0.0.20261203.31/) | [Stable](https://noironetworks.github.io/test-cicd-status/release.html?release=0.0.20261203.31) |

All three package downloads matched their retained receipts. The live pages
showed nine matching image digests each. Full reports were retained on the
dedicated test branch. The Pages copy used lossless compression for large
reports to fit the site limit and preserved all existing test records.
[Full test status](https://github.com/noironetworks/test-cicd-status/commit/376d0b20b08c23cb65060b1f734c48a25bb32ce6) ·
[Test Pages commit](https://github.com/noironetworks/test-cicd-status/commit/4f3057eaca5fc04e1dc17ee0233e4812c0b2e0ca)

The missing-image RC test stopped before either TestPyPI upload or status
publication. The ACC draft records the hosted publisher runs and negative test.
[ACC rehearsal evidence](https://github.com/noironetworks/acc-provision/pull/1475) Both
[OpFlex stale retry orders](https://github.com/noironetworks/opflex/pull/707)
preserved the newer base aliases. The default-branch rehearsal separately
exercised retained-byte recovery. MMR-specific hosted denied-status-write,
status-only repair and `.postN` recovery remain outstanding.
Production signing and promotion require separate qualification.

## Cutover checklist

1. Agree on a release window with the Jenkins and repository owners. Pause
   production tag creation during the staged rollout and identify old OpFlex
   runs that could still publish if retried.
2. Finish review and verify required checks on exact heads. Record any remaining
   static-analysis disposition. Merge CICD before its callers. Verify that the latest
   commit on the matching CICD branch contains the expected release tooling.
3. Confirm the tagger and effective source, release, helper, suffix and base
   digest settings. Verify the publication destinations, credential scopes and
   retired Travis configuration. Keep existing release tags and packages intact.
4. Qualify the production status portal and CVE refresher, the allowed report
   set, status repair, alert delivery, and retained evidence access. Confirm
   signed image-refresh authorization at the publication boundary. Enable
   status with compatible readers and confirm how advisory scanner failures
   appear in the portal. [Portal changes](https://github.com/noironetworks/cicd-status/pull/20)
5. Prepare the approved image cohort and verify RC/stable consumer promotion
   by digest. Verify all nine image records in the selected release's `.z`
   stream before starting RC or stable ACC publication. Confirm the production signing procedure, release lock and
   same-commit checks. Verify the package, image and status paths independently
   before the first authorized production release.
6. For the first release, compare the published manifest digests, package
   receipt and production status against the approved inputs. If a stage fails,
   stop downstream promotion and retain receipts and reports for recovery.
   Archive required evidence before workflow artifact expiry.

Coordinate changes to CICD `main` from production ACC lock preparation
through publication. An advance between signing and the release run can
make the captured helper SHA differ from the signed lock and stop the run.
Verify that the active branch protection requires review before relying on
`main` for production releases.
