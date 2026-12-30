#!/usr/bin/env bash
set -euo pipefail
tag="${1:?release tag}"
inputs="${2:?artifact directory}"
out="${3:?output directory}"
commit="${4:?tested commit}"
[[ "$commit" =~ ^[0-9a-f]{40}$ ]] || { echo "invalid tested commit" >&2; exit 1; }
[[ "$tag" =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]] || { echo "invalid release tag" >&2; exit 1; }
mkdir -p "$out"
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT
verify_metadata(){
  local binary="$1" os="$2" arch="$3" metadata
  metadata="$(go version -m "$binary")"
  # Go intentionally omits ldflags from -trimpath build metadata.
  # Exact VCS identity, clean tree and target are independently checked;
  # native version smoke and common versioned ldflags are in CI.
  grep -Fx -- $'\tbuild\tvcs.revision='"$commit" <<< "$metadata"
  grep -Fx -- $'\tbuild\tvcs.modified=false' <<< "$metadata"
  grep -Fx -- $'\tbuild\tGOOS='"$os" <<< "$metadata"
  grep -Fx -- $'\tbuild\tGOARCH='"$arch" <<< "$metadata"
}
# Recheck every core archive's internal manifest and executable metadata from
# the exact build run, then publish versioned archive names.
for os in linux darwin; do
  for arch in amd64 arm64; do
    name="herdlink-$os-$arch"
    src="$inputs/$name/$name.tar.gz"
    test -s "$src"
    mkdir -p "$tmp/$name"
    expected="$(printf '%s\n' ./ ./LICENSE ./PROTOCOL.md ./README.md ./SHA256SUMS ./herdlink ./herdr-plugin.toml | LC_ALL=C sort)"
    actual="$(tar -tzf "$src" | LC_ALL=C sort)"
    [[ "$actual" == "$expected" ]] || { echo "Unexpected files in $name" >&2; exit 1; }
    tar -xzf "$src" -C "$tmp/$name"
    (cd "$tmp/$name" && sha256sum -c SHA256SUMS)
    verify_metadata "$tmp/$name/herdlink" "$os" "$arch"
    test -x "$tmp/$name/herdlink"
    if [[ "$os/$arch" == linux/amd64 ]]; then
      [[ "$("$tmp/$name/herdlink" version)" == "$tag" ]]
    fi
    cp "$src" "$out/herdlink-$tag-$os-$arch.tar.gz"
  done
done

gui(){
  local artifact="$1" file="$2" destination="$3" os="$4" arch="$5"
  local archive="$inputs/$artifact/$file"
  (cd "$inputs/$artifact" && sha256sum -c SHA256SUMS)
  unzip -tq "$archive"
  if [[ "$os" == darwin ]]; then
    unzip -p "$archive" HerdLink.app/Contents/MacOS/HerdLink > "$tmp/$artifact.bin"
    chmod 700 "$tmp/$artifact.bin"
    verify_metadata "$tmp/$artifact.bin" darwin "$arch"
    # Validate release version, menu bar mode and app icon packaging.
    python3 - "$archive" "${tag#v}" <<'PYTHON'
import plistlib, sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    app = "HerdLink.app/Contents/"
    info = plistlib.loads(z.read(app + "Info.plist"))
    assert info["CFBundleShortVersionString"] == sys.argv[2]
    assert info["CFBundleVersion"] == sys.argv[2]
    assert info["LSUIElement"] is True
    assert info["CFBundleIconFile"] == "HerdLink.icns"
    assert len(z.read(app + "Resources/HerdLink.icns")) > 0
    for name in ("LICENSE", "README.md"):
        assert len(z.read(app + "Resources/" + name)) > 0
PYTHON
  else
    for binary in HerdLink.exe herdlink-cli.exe; do
      unzip -p "$archive" "$binary" > "$tmp/$binary"
      chmod 700 "$tmp/$binary"
      verify_metadata "$tmp/$binary" windows amd64
    done
    for doc in LICENSE README.md PROTOCOL.md; do unzip -p "$archive" "$doc" > "$tmp/$doc"; test -s "$tmp/$doc"; done
  fi
  cp "$archive" "$out/$destination"
}
gui HerdLink-desktop-macos-amd64 HerdLink-macos-amd64.zip "herdlink-$tag-desktop-macos-amd64.zip" darwin amd64
# Release uses cross-built Apple Silicon fallback if the native artifact
# is absent; the Apple SDK build has already verified lipo, icon, codesign.
if [[ -d "$inputs/HerdLink-desktop-macos-arm64" ]]; then
  arm=HerdLink-desktop-macos-arm64
else
  arm=HerdLink-desktop-macos-arm64-cross
fi
gui "$arm" HerdLink-macos-arm64.zip "herdlink-$tag-desktop-macos-arm64.zip" darwin arm64
gui HerdLink-desktop-windows-amd64 HerdLink-windows-amd64.zip "herdlink-$tag-desktop-windows-amd64.zip" windows amd64
(cd "$out" && sha256sum "herdlink-$tag-"*.tar.gz "herdlink-$tag-"*.zip > SHA256SUMS && sha256sum -c SHA256SUMS)
[[ "$(find "$out" -maxdepth 1 -type f | wc -l | tr -d ' ')" == 8 ]]
