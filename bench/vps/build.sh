#!/usr/bin/env bash
# Builds static rustyproxy and rustyproxy-bench of a git revision into DIR, with the
# Dockerfile's image.
# usage: build.sh REVISION DIR
set -euo pipefail
rev=${1:?usage: build.sh REVISION DIR} out=${2:?usage: build.sh REVISION DIR}
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
tmp=$(mktemp -d)
trap 'git -C "$repo" worktree remove --force "$tmp/src"; rm -rf "$tmp"' EXIT
git -C "$repo" worktree add --detach -q "$tmp/src" "$rev"
mkdir -p "$out"
docker run --rm -v "$tmp/src:/src:ro" -v "$(realpath "$out"):/out" \
  -v rpbench-cargo:/usr/local/cargo/registry -w /src rust:1.99-alpine sh -c "
    cargo build -q --release --locked --workspace --target-dir /tmp/target
    cd /tmp/target/release && cp rustyproxy rustyproxy-bench /out
    chown $(id -u):$(id -g) /out/rustyproxy /out/rustyproxy-bench"
