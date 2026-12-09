#!/bin/sh
set -eu
cd "$(dirname "$0")"
cargo build --locked --release --target-dir target
dest=${1:-../../chatlog_keeper/scripts/libchatlog_wechat_decrypt.so}
tmp=$(mktemp "${dest}.XXXXXX")
trap 'rm -f "$tmp"' EXIT
install -m 755 target/release/libchatlog_wechat_decrypt.so "$tmp"
mv -f "$tmp" "$dest"
