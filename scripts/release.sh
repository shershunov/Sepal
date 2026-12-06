#!/usr/bin/env bash
# Writes the release files to target/dist: sepal.exe, LICENSE.txt, THIRD-PARTY-NOTICES.txt and
# SHA256SUMS.txt.
set -euo pipefail

cd "$(dirname "$0")/.."
PYTHON="${PYTHON:-python}"
dist=target/dist

# The check of the binary needs the list of the private terms. An empty file is valid.
if [[ ! -f .private-terms ]]; then
  echo "error: the file .private-terms does not exist. Make it, also as an empty file." >&2
  exit 1
fi

# The panic messages hold the paths of the source files: the dependencies, the standard library
# of the toolchain and the repository. These paths show the user name of the build computer, so
# the build replaces them with short names. The encoded form of the flags permits a space in a
# path.
cargo_home="$(cygpath -w "${CARGO_HOME:-$HOME/.cargo}")"
sysroot="$(cygpath -w "$(rustc --print sysroot)")"
repository="$(cygpath -w "$PWD")"
separator=$'\x1f'
CARGO_ENCODED_RUSTFLAGS="--remap-path-prefix=$cargo_home=cargo"
for index in "${CARGO_HOME:-$HOME/.cargo}"/registry/src/*/; do
  CARGO_ENCODED_RUSTFLAGS+="$separator--remap-path-prefix=$(cygpath -w "${index%/}")=crates"
done
CARGO_ENCODED_RUSTFLAGS+="$separator--remap-path-prefix=$sysroot=rust"
CARGO_ENCODED_RUSTFLAGS+="$separator--remap-path-prefix=$repository=sepal"
# A clean Windows has no VCRUNTIME140.dll, so the binary contains the Visual C++ runtime.
CARGO_ENCODED_RUSTFLAGS+="$separator-Ctarget-feature=+crt-static"
# The universal C runtime is a part of Windows 10 and later, so the binary uses its DLLs.
CARGO_ENCODED_RUSTFLAGS+="$separator-Clink-arg=/NODEFAULTLIB:libucrt.lib"
CARGO_ENCODED_RUSTFLAGS+="$separator-Clink-arg=/DEFAULTLIB:ucrt.lib"
export CARGO_ENCODED_RUSTFLAGS
# A separate target folder keeps the usual builds without the flags. With `--target`, the flags
# apply only to the binary and not to the build scripts.
target=x86_64-pc-windows-msvc
cargo build -p sepal --release --locked --target "$target" --target-dir target/release-build

rm -rf "$dist"
mkdir -p "$dist"
cp "target/release-build/$target/release/sepal.exe" "$dist/sepal.exe"
cp LICENSE "$dist/LICENSE.txt"
bash scripts/notices.sh "$dist/THIRD-PARTY-NOTICES.txt" >/dev/null

for path in "$cargo_home" "$repository" "$(cygpath -w "$HOME")" "$(cygpath -m "$HOME")" "$(cygpath -m "$PWD")"; do
  # Windows ignores the letter case of a path, so the check ignores it too.
  if grep -a -i -q -F "$path" "$dist/sepal.exe"; then
    echo "error: sepal.exe holds the local path $path" >&2
    exit 1
  fi
done
if grep -a -i -q -E 'vcruntime[0-9]+\.dll|msvcp[0-9]+\.dll' "$dist/sepal.exe"; then
  echo "error: sepal.exe needs the Visual C++ runtime DLLs" >&2
  exit 1
fi
"$PYTHON" -I tools/privatecheck.py --binary "$dist/sepal.exe"

(cd "$dist" && sha256sum sepal.exe LICENSE.txt THIRD-PARTY-NOTICES.txt >SHA256SUMS.txt)
cat "$dist/SHA256SUMS.txt"
