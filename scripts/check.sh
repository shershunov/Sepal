#!/usr/bin/env bash
# The gate of Sepal. "full" runs each step in order and stops at the first failure.
set -euo pipefail

cd "$(dirname "$0")/.."

PYTHON="${PYTHON:-python}"
STE_LINT="${STE_LINT:-}"

step() { printf '\n== %s\n' "$1"; }

step_fmt() { step "fmt"; cargo fmt --all --check; }
step_clippy() {
  step "clippy"
  cargo clippy --workspace --all-targets --locked -- -D warnings
  cargo clippy --workspace --all-targets --locked --features sepal/demo -- -D warnings
}
step_test() { step "test"; cargo test --workspace --locked; }
step_doc() { step "doc"; RUSTDOCFLAGS="-D warnings" cargo doc --workspace --no-deps --locked; }
step_deny() { step "deny"; cargo deny --locked check; }
step_audit() { step "audit"; cargo audit; }
step_machete() { step "machete"; cargo machete; }
step_typos() { step "typos"; typos; }
step_private() { step "private"; "$PYTHON" -I tools/privatecheck.py; }

step_ste() {
  step "ste"
  if [[ -z "$STE_LINT" || ! -f "$STE_LINT" ]]; then
    echo "notice: the variable STE_LINT gives no checker. The step passes."
    return 0
  fi
  # The step runs the checker in a temporary folder, so the path of the checker must be absolute.
  local checker files sources comments status=0
  checker="$(realpath "$STE_LINT")"
  mapfile -t files < <(git ls-files --cached --others --exclude-standard -- ':(glob)docs/*.md' ':(glob)*.md')
  if ((${#files[@]})); then
    "$PYTHON" -I "$checker" "${files[@]}" || status=1
  fi
  # Each source file gives one text file with its comments at their original line numbers.
  mapfile -t sources < <(git ls-files --cached --others --exclude-standard -- '*.rs' 'app/ui/*.slint'     '*.toml' 'justfile' 'scripts/*.sh' 'scripts/*.mjs')
  comments="$(mktemp -d)"
  "$PYTHON" -I tools/comment_text.py "$comments" "${sources[@]}"
  (cd "$comments" && find . -name '*.md' | sed 's|^\./||' | sort | xargs "$PYTHON" -I "$checker") || status=1
  rm -rf "$comments"
  return "$status"
}

full() {
  step_fmt
  step_clippy
  step_test
  step_doc
  step_deny
  step_audit
  step_machete
  step_typos
  step_ste
  step_private
}

case "${1:-full}" in
  full) full ;;
  fmt | clippy | test | doc | deny | audit | machete | typos | ste | private) "step_$1" ;;
  *)
    echo "unknown step: $1" >&2
    exit 2
    ;;
esac
