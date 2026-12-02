#!/usr/bin/env bash
# RUSTSEC-2026-0620: curve25519-dalek up to 5.0.0 can compute a wrong scalar multiplication on its
# AVX-512 backend. mohar-core must refuse to build in both ways that backend gets picked, until the
# lock file is on curve25519-dalek 5.1.0 or later (#244). Run from the repo root.
set -euo pipefail

target="${CARGO_TARGET_DIR:-target}/avx512"
# An explicit --target keeps RUSTFLAGS off build scripts, which would hit SIGILL on a CPU without
# AVX-512. The checks only compile, so they work on any x86_64 machine.
host="$(rustc -vV | sed -n 's/^host: //p')"
err="$(mktemp)"
trap 'rm -f "$err"' EXIT

for flags in '--cfg curve25519_dalek_backend="avx512"' '-C target-feature=+avx512ifma,+avx512vl'; do
  if RUSTFLAGS="-D warnings $flags" CARGO_TARGET_DIR="$target" \
    cargo check -p mohar-core --locked --target "$host" 2>"$err"; then
    echo "mohar-core built with $flags; it must refuse" >&2
    exit 1
  fi
  if ! grep -q 'RUSTSEC-2026-0620' "$err"; then
    echo "mohar-core failed with $flags, but not on the RUSTSEC-2026-0620 guard:" >&2
    cat "$err" >&2
    exit 1
  fi
  echo "refused: $flags"
done
