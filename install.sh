#!/bin/sh
set -eu
repo="catoncat/jt"
version="${JT_VERSION:-latest}"
os=$(uname -s | tr '[:upper:]' '[:lower:]')
arch=$(uname -m)
case "$os:$arch" in
  darwin:arm64) target="darwin-arm64" ;;
  linux:x86_64|linux:amd64) target="linux-amd64" ;;
  linux:aarch64|linux:arm64) target="linux-arm64" ;;
  *) echo "jt: unsupported platform $os/$arch" >&2; exit 1 ;;
esac
if [ "$version" = latest ]; then
  base="https://github.com/$repo/releases/latest/download"
else
  base="https://github.com/$repo/releases/download/$version"
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
curl -fsSL "$base/jt-$target" -o "$tmp/jt"
chmod 755 "$tmp/jt"
dest="${JT_INSTALL_DIR:-$HOME/.local/bin}"
skills="${JT_SKILLS_DIR:-$HOME/.agents/skills}"
skill="$skills/jiantieban-secret"
if [ ! -L "$skill" ]; then
  ref="main"; [ "$version" = latest ] || ref="$version"
  mkdir -p "$skill"
  curl -fsSL "https://raw.githubusercontent.com/$repo/$ref/skills/jiantieban-secret/SKILL.md" -o "$tmp/SKILL.md"
  test -s "$tmp/SKILL.md"
  install -m 644 "$tmp/SKILL.md" "$skill/SKILL.md"
  printf '%s\n' "installed agent skill to $skill"
fi
mkdir -p "$dest"
install "$tmp/jt" "$dest/jt"
printf '%s\n' "installed jt to $dest/jt"
