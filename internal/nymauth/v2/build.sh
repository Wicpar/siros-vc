#!/usr/bin/env bash
# Called from the repository root by make nymv2-lib.
set -euo pipefail

src="$PWD/internal/nymauth/v2"
cache="$PWD/bin/nymv2-src"
mkdir -p "$cache"
stage=$(mktemp -d "$cache/build.XXXXXXXX")
trap 'rm -rf -- "$stage"' EXIT

# Cache only the Git objects. Apply each patch to a fresh copy of the exact
# commit so local edits and leftovers from older builds cannot enter the crate.
prepare() {
    local name=$1 repo=$2 rev=$3
    local objects="$cache/$name.git" dest="$stage/$name"
    git init --quiet --bare "$objects"
    if ! git -C "$objects" cat-file -e "$rev^{commit}" 2>/dev/null; then
        git -C "$objects" fetch --no-tags --depth=1 "$repo" "$rev"
    fi
    git init --quiet "$dest"
    git -C "$objects" archive "$rev" | tar -xf - -C "$dest"
    git -C "$dest" apply --unidiff-zero "$src/$name.patch"
}

prepare lf https://github.com/google/longfellow-zk.git fde2947ad7d3b9a7ea603711da63739faf26ae21
prepare wallet https://github.com/sirosfoundation/siros-wallet-core.git 975426e5a8522516a6bcbe7303ec870a5533fecb

mkdir "$stage/native"
cp "$src"/{Cargo.toml,Cargo.lock,rust-toolchain.toml} "$stage/native/"
cp -R "$src/src" "$stage/native/"
cd "$stage/native"
cargo build --locked --release --target-dir "$1"
