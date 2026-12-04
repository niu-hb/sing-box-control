#!/usr/bin/env bash
set -euo pipefail

src=$(realpath "$1")
out=$(realpath -m "$2")
version=$3
commit=36c518d82febfc36a2ce65ab5557ab14948e9afa
test "$(git -C "$src" rev-parse HEAD)" = "$commit"
test -z "$(git -C "$src" status --porcelain --untracked-files=no)"

go -C "$src" mod vendor
python3 scripts/prepare-sbc-core.py "$src"
for arch in amd64 arm64; do
  mkdir -p "$out/$arch"
  CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go -C "$src" build -mod=vendor -trimpath \
    -tags with_quic,with_utls,with_acme -ldflags "-s -w -X github.com/sagernet/sing-box/constant.Version=$version" \
    -o "$out/$arch/sbc-core" ./cmd/sing-box
  install -m 0644 "$src/LICENSE" "$out/$arch/sbc-core-LICENSE"
done
test "$("$out/amd64/sbc-core" version -n)" = "$version"
