#!/usr/bin/env bash
# Ubuntu/Debian: системные зависимости из APT и официальная сборка Node.js при необходимости.
set -euo pipefail

node_supported() { "$1" -e 'const [a,b]=process.versions.node.split(".").map(Number);process.exit(a>22||a===22&&b>=13?0:1)' >/dev/null 2>&1; }
choose_node() {
  local existing
  for existing in /opt/ssh-telegram-node/bin/node "$(command -v node || true)";do
    [[ -n "$existing" && -x "$existing" ]] && node_supported "$existing" && { printf '%s\n' "$existing";return 0; }
  done
  return 1
}
install_node() {
  local arch filename checksum work version base=https://nodejs.org/dist/latest-v22.x
  case "$(uname -m)" in x86_64) arch=x64;; aarch64|arm64) arch=arm64;; *) echo 'Для этой архитектуры установите Node.js 22.13+ вручную.' >&2;return 1;;esac
  work=$(mktemp -d)
  (
    trap 'rm -rf "$work"' EXIT
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 120 "$base/SHASUMS256.txt" -o "$work/SHASUMS256.txt"
    filename=$(awk -v a="$arch" '$2 ~ ("^node-v22\\.[0-9]+\\.[0-9]+-linux-" a "\\.tar\\.xz$") { print $2 }' "$work/SHASUMS256.txt")
    [[ "$filename" =~ ^node-v22\.[0-9]+\.[0-9]+-linux-(x64|arm64)\.tar\.xz$ ]] || { echo 'Не удалось определить официальную сборку Node.js';exit 1; }
    version="${filename%-linux-*}";version="${version#node-}"
    curl -fsSL --proto '=https' --tlsv1.2 --connect-timeout 15 --max-time 300 "https://nodejs.org/dist/$version/$filename" -o "$work/$filename"
    (cd "$work";awk -v f="$filename" '$2==f {print}' SHASUMS256.txt | sha256sum --check --strict -)
    local stage
    stage=$(mktemp -d /opt/ssh-telegram-node.staging.XXXXXX)
    trap 'rm -rf "$work" "$stage"' EXIT
    tar -xJf "$work/$filename" --strip-components=1 -C "$stage" --no-same-owner
    node_supported "$stage/bin/node" || exit 1
    chmod 0755 "$stage"
    if [[ -e /opt/ssh-telegram-node ]];then mv /opt/ssh-telegram-node "/opt/ssh-telegram-node.previous.$(date +%s)";fi
    mv "$stage" /opt/ssh-telegram-node
  )
}
install_apt_dependencies() {
  [[ $EUID -eq 0 ]] || return 1
  command -v apt-get >/dev/null || return 1
  apt-get update
  DEBIAN_FRONTEND=noninteractive apt-get install -y ca-certificates curl git xz-utils openssl util-linux
  if ! choose_node >/dev/null;then install_node;fi
}
