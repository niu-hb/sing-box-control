#!/usr/bin/env bash
set -euo pipefail
export LC_ALL=C

src=$(realpath "$1")
out=$(realpath -m "$2")
manifest=config/compatibility.json
read -r version revision tags < <(python3 - "$manifest" <<'PYTHON'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as source:
    meta = json.load(source)["sing_box"]["stats_package"]
print(meta["upstream_version"], meta["package_revision"], ",".join(meta["build_tags"]))
PYTHON
)
[[ $version =~ ^[0-9]+\.[0-9]+\.[0-9]+$ && $revision =~ ^[1-9][0-9]*$ ]]
case ",$tags," in *,with_v2ray_api,*) ;; *) exit 1 ;; esac
test "$(git -C "$src" describe --tags --exact-match HEAD)" = "v$version"
export SOURCE_DATE_EPOCH
SOURCE_DATE_EPOCH=$(git -C "$src" show -s --format=%ct HEAD)
work=$(mktemp -d)
trap 'rm -rf -- "$work"' EXIT
mkdir -p "$out"
for arch in amd64 arm64; do
  stage="$work/$arch"
  install -d "$stage/DEBIAN" "$stage/usr/bin" "$stage/usr/share/doc/sing-box-stats"
  (cd "$src"; CGO_ENABLED=0 GOOS=linux GOARCH="$arch" go build -trimpath -tags "$tags" \
    -ldflags "-s -w -X github.com/sagernet/sing-box/constant.Version=$version" \
    -o "$stage/usr/bin/sing-box-stats" ./cmd/sing-box)
  install -m 0644 "$src/LICENSE" "$stage/usr/share/doc/sing-box-stats/copyright"
  cat > "$stage/DEBIAN/control" <<EOF
Package: sing-box-stats
Version: $version-$revision
Architecture: $arch
Maintainer: Sing-box Control maintainers
Section: net
Priority: optional
Description: sing-box with V2Ray traffic statistics support
 This package provides /usr/bin/sing-box-stats for explicit service selection.
EOF
  dpkg-deb --root-owner-group --build "$stage" "$out/sing-box-stats_${version}-${revision}_$arch.deb"
done
binary="$work/$(dpkg --print-architecture)/usr/bin/sing-box-stats"
"$binary" version | awk -v v="$version" '$1=="sing-box" && $2=="version" && $3==v {version=1} /with_v2ray_api/ {stats=1} END {exit !(version && stats)}'
printf '%s\n' '{"experimental":{"v2ray_api":{"listen":"127.0.0.1:18091","stats":{"enabled":true}}}}' > "$work/stats.json"
"$binary" check -c "$work/stats.json"
