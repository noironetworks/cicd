#!/bin/bash
if [[ "${GITHUB_ACTIONS:-false}" == "true" && "${CI_EVIDENCE_MODE:-}" == "prepared-v1" ]]; then
  set -Eeuo pipefail
else
  set -x
fi
SCRIPTS_DIR=$(dirname "${BASH_SOURCE[0]}")
source "$SCRIPTS_DIR/globals.sh"

IMAGE_BUILD_REGISTRY=$1
IMAGE=$2
IMAGE_BUILD_TAG=$3
OTHER_IMAGE_TAGS=${4//,/ }
BASE_IMAGE=$5

if [[ "${GITHUB_ACTIONS:-false}" == "true" && "${CI_EVIDENCE_MODE:-}" == "prepared-v1" ]]; then
  : "${CI_ARTIFACT_DIR:?CI_ARTIFACT_DIR is required}"
  : "${QUAY_NOIRO_DOCKER_CONFIG:?QUAY_NOIRO_DOCKER_CONFIG is required}"
  unset TRAVIS_TAGGER GH_TOKEN PYPI_PASS TEST_PYPI_PASS
  exec python3 "$SCRIPTS_DIR/image_publication.py" \
    --artifacts "${CI_ARTIFACT_DIR}" --registry "${IMAGE_BUILD_REGISTRY}" \
    --image "${IMAGE}" --tag "${IMAGE_BUILD_TAG}" --other-tags "${OTHER_IMAGE_TAGS}" \
    --base-image "${BASE_IMAGE}" --z-tag "${IMAGE_Z_TAG}" \
    --dated-tag "${TRAVIS_TAG_WITH_UPSTREAM_ID_DATE_TRAVIS_BUILD_NUMBER}" \
    --quay-config "${QUAY_NOIRO_DOCKER_CONFIG}"
fi
BUILT_IMAGE=${IMAGE_BUILD_REGISTRY}/${IMAGE}:${IMAGE_BUILD_TAG}
OTHER_IMAGE_TAGS="${OTHER_IMAGE_TAGS} ${IMAGE_Z_TAG}"

curl -sSfL https://raw.githubusercontent.com/anchore/grype/main/install.sh | sh -s -- -b /tmp
curl -sSfL https://raw.githubusercontent.com/docker/sbom-cli-plugin/main/install.sh | sh -s --


docker sbom --format spdx-json ${BUILT_IMAGE} | /tmp/grype | tee /tmp/cve.txt
docker sbom ${BUILT_IMAGE} | tee /tmp/sbom.txt

docker sbom --format spdx-json ${BASE_IMAGE} | /tmp/grype | tee /tmp/cve-base.txt

docker login -u=$QUAY_TRAVIS_NOIROLABS_ROBO_USER -p=$QUAY_TRAVIS_NOIROLABS_ROBO_PSWD quay.io
docker push ${BUILT_IMAGE}

for OTHER_TAG in ${OTHER_IMAGE_TAGS}; do
 docker tag ${BUILT_IMAGE} ${QUAY_REGISTRY}/${IMAGE}:${OTHER_TAG}
 docker push ${QUAY_REGISTRY}/${IMAGE}:${OTHER_TAG}
done

docker login -u=$QUAY_TRAVIS_NOIRO_ROBO_USER -p=$QUAY_TRAVIS_NOIRO_ROBO_PSWD quay.io
docker tag ${BUILT_IMAGE} ${QUAY_NOIRO_REGISTRY}/${IMAGE}:${TRAVIS_TAG_WITH_UPSTREAM_ID_DATE_TRAVIS_BUILD_NUMBER}
docker push ${QUAY_NOIRO_REGISTRY}/${IMAGE}:${TRAVIS_TAG_WITH_UPSTREAM_ID_DATE_TRAVIS_BUILD_NUMBER}
docker tag ${BUILT_IMAGE} ${QUAY_NOIRO_REGISTRY}/${IMAGE}:${IMAGE_Z_TAG}
docker push ${QUAY_NOIRO_REGISTRY}/${IMAGE}:${IMAGE_Z_TAG}

docker login -u=$DOCKER_NOIRO_USER -p=$DOCKER_NOIRO_PSWD docker.io
docker tag ${BUILT_IMAGE} ${DOCKER_REGISTRY}/${IMAGE}:${TRAVIS_TAG_WITH_UPSTREAM_ID_DATE_TRAVIS_BUILD_NUMBER}
docker push ${DOCKER_REGISTRY}/${IMAGE}:${TRAVIS_TAG_WITH_UPSTREAM_ID_DATE_TRAVIS_BUILD_NUMBER}
docker tag ${BUILT_IMAGE} ${DOCKER_REGISTRY}/${IMAGE}:${IMAGE_Z_TAG}
docker push ${DOCKER_REGISTRY}/${IMAGE}:${IMAGE_Z_TAG}