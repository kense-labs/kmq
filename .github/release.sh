#!/usr/bin/env bash
set -euo pipefail

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

case "$PLATFORM" in
  macos-arm64)
    export PATH="$(brew --prefix openssl@3)/bin:$PATH"
    target=macos-arm64-core
    digest=08dde9e040447171f2d3bdc4cbd449c7f700de3eaab607868d45339b2facbe70
    ;;
  linux-x64)
    target=linux-x64
    digest=c6d5d76d29825e7ca891de51f9d54642af82e2db91834b616f6d365ef9b86b89
    ;;
  linux-arm64)
    target=linux-arm64-cloud
    digest=9c3e82ac8bd9d13e5c307d71e917065f9352668b4fa956312037172def90b275
    ;;
  *)
    echo "Unsupported PLATFORM: $PLATFORM" >&2
    exit 1
    ;;
esac

compiler="klang-v0.8.5-$target"
curl -fsSL --retry 3 \
  "https://github.com/kense-labs/klang/releases/download/v0.8.5/$compiler.tar.gz" \
  -o "$work/k.tar.gz"
if command -v sha256sum >/dev/null 2>&1; then
  echo "$digest  $work/k.tar.gz" | sha256sum -c -
else
  echo "$digest  $work/k.tar.gz" | shasum -a 256 -c -
fi
tar xzf "$work/k.tar.gz" -C "$work"

export K_STDLIB="$work/$compiler/stdlib"
export K="$work/$compiler/k"

mkdir -p build dist
"$K" --version
"$K" install --locked
make audit build
./build/kmq doctor
make test e2e

TAG="${RELEASE_TAG:-v$(sed -n 's/^[[:space:]]*version[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' k.kcl | head -1)}"
bundle="kmq-${TAG}-${PLATFORM}"
mkdir -p "$work/$bundle"
cp build/kmq build/kmq-bench README.md README.zh-CN.md ARCHITECTURE.md LICENSE "$work/$bundle/"
for notice in LICENSE LICENSE-APACHE NOTICE; do
  if [ -f "$work/$compiler/$notice" ]; then
    cp "$work/$compiler/$notice" "$work/$bundle/K-$notice"
  fi
done
tar czf "dist/$bundle.tar.gz" -C "$work" "$bundle"
ls -lh "dist/$bundle.tar.gz"
