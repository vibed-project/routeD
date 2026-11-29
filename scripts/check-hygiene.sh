#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# check-hygiene.sh: the Rust toolchain pin and the cargo-deny version must
# agree everywhere they are repeated.
set -euo pipefail
cd "$(dirname "$0")/.."
fail=0
pin="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' rust-toolchain.toml)"
[ -n "$pin" ] || { echo "hygiene: no channel in rust-toolchain.toml"; exit 1; }
minor="${pin%.*}"

for f in build/toolchain.Containerfile build/routed.Dockerfile build/routed-operator.Dockerfile; do
  [ -f "$f" ] || continue
  if ! grep -qE "FROM docker.io/library/rust:${minor}(\.[0-9]+)?-bookworm" "$f"; then
    echo "hygiene: $f does not use rust:${minor}-bookworm"
    fail=1
  fi
done

ci=.github/workflows/ci.yaml
if [ -f "$ci" ] && grep -q 'dtolnay/rust-toolchain@' "$ci"; then
  if ! grep -q "dtolnay/rust-toolchain@${pin}" "$ci"; then
    echo "hygiene: $ci rust-toolchain action is not pinned to ${pin}"
    fail=1
  fi
fi

# cargo-deny: PR CI, the release gate and the toolchain image must run the
# same version, or they can disagree about advisories (v0.1.4's release gate
# failed on an advisory PR CI no longer reported).
deny_pin="$(sed -n 's/^ARG CARGO_DENY_VERSION=//p' build/toolchain.Containerfile)"
[ -n "$deny_pin" ] || { echo "hygiene: no CARGO_DENY_VERSION in build/toolchain.Containerfile"; exit 1; }
for f in .github/workflows/ci.yaml .github/workflows/release.yml; do
  [ -f "$f" ] || continue
  for v in $(grep -oE 'cargo-deny@[0-9][0-9.]*' "$f" | sed 's/cargo-deny@//'); do
    if [ "$v" != "$deny_pin" ]; then
      echo "hygiene: $f uses cargo-deny ${v}, toolchain image pins ${deny_pin}"
      fail=1
    fi
  done
  if ! grep -q "cargo-deny@${deny_pin}" "$f"; then
    echo "hygiene: $f does not install cargo-deny@${deny_pin}"
    fail=1
  fi
done

if [ "$fail" -eq 0 ]; then echo "ok: toolchain pin ${pin} and cargo-deny ${deny_pin} consistent"; fi
exit "$fail"
