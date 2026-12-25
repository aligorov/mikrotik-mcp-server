#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT_DIR"

IMAGE="${GHCR_IMAGE:-ghcr.io/aligorov/routeros-aligorov/mikrotik-mcp-server}"
BUILDER="${BUILDX_BUILDER:-multiarch}"
PLATFORMS="${DOCKER_PLATFORMS:-linux/arm64,linux/amd64}"

VERSION="$(sed -n 's/^version = "\([^"]*\)"/\1/p' Cargo.toml | head -n1)"
if [[ ! "$VERSION" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]]; then
  echo "ERROR: Invalid semver in Cargo.toml: '$VERSION'" >&2
  exit 1
fi
MAJOR="${BASH_REMATCH[1]}"
MINOR="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}"
VCS_REF="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
BUILD_DATE="$(date -u +"%Y-%m-%dT%H:%M:%SZ")"

echo "==> Version: $VERSION (tags: :$VERSION, :$MINOR, :$MAJOR, commit: $VCS_REF)"
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo clippy --locked --all-targets --features container -- -D warnings
cargo test --locked --features container

if [[ "${1:-}" == "--dry-run" ]]; then
  echo "==> Dry-run: building local image ($IMAGE:$VERSION) for host architecture..."
  docker build \
    --build-arg "APP_VERSION=$VERSION" \
    --build-arg "VCS_REF=$VCS_REF" \
    --build-arg "BUILD_DATE=$BUILD_DATE" \
    -t "$IMAGE:$VERSION" \
    "$ROOT_DIR"
  echo "==> Dry-run complete: $IMAGE:$VERSION"
  exit 0
fi

echo "==> Building & pushing multiarch Docker image ($PLATFORMS)..."
docker buildx build \
  --builder "$BUILDER" \
  --platform "$PLATFORMS" \
  --provenance=mode=max \
  --sbom=true \
  --build-arg "APP_VERSION=$VERSION" \
  --build-arg "VCS_REF=$VCS_REF" \
  --build-arg "BUILD_DATE=$BUILD_DATE" \
  -t "$IMAGE:$VERSION" \
  -t "$IMAGE:$MINOR" \
  -t "$IMAGE:$MAJOR" \
  -t "$IMAGE:latest" \
  --push \
  "$ROOT_DIR"

echo "==> Done: $IMAGE:$VERSION ($IMAGE:$MINOR, $IMAGE:$MAJOR)"
