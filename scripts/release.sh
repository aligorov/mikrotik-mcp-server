#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

IMAGE="${GHCR_IMAGE:-ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server}"
BUILDER="${BUILDX_BUILDER:-multiarch}"
PLATFORMS="${DOCKER_PLATFORMS:-linux/arm64,linux/amd64,linux/386,linux/arm/v7}"

VERSION="$(node -p "require('./package.json').version")"
if [[ ! "$VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  echo "ERROR: Invalid semver in package.json: '$VERSION'" >&2
  exit 1
fi
MAJOR="${BASH_REMATCH[1]}"
MINOR="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"

PUSH_FLAG="--push"
if [[ "${1:-}" == "--dry-run" ]]; then
  PUSH_FLAG=""
fi

echo "==> Version: $VERSION (tags: :$VERSION, :$MINOR, :$MAJOR)"
npm run build
npm test

echo "==> Building multiarch Docker image ($PLATFORMS)..."
docker buildx build \
  --builder "$BUILDER" \
  --platform "$PLATFORMS" \
  --build-arg "APP_VERSION=$VERSION" \
  -t "$IMAGE:$VERSION" \
  -t "$IMAGE:$MINOR" \
  -t "$IMAGE:$MAJOR" \
  -t "$IMAGE:latest" \
  ${PUSH_FLAG:+$PUSH_FLAG} \
  "$ROOT_DIR"

echo "==> Done: $IMAGE:$VERSION ($IMAGE:$MINOR, $IMAGE:$MAJOR)"
