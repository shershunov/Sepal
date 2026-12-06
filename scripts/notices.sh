#!/usr/bin/env bash
# Writes the list of the third-party licenses of a release. The first part is the licenses of the
# crates from cargo about. The second part is the licenses that no crate has a file for. They cover
# the fonts, the icons and the list of common passwords.
set -euo pipefail

cd "$(dirname "$0")/.."
out="${1:-target/THIRD-PARTY-NOTICES.txt}"
cargo about generate --offline about.hbs -o "$out"
{
  printf '\n================================================================================\n'
  printf 'SIL Open Font License 1.1\nUsed by: the font Onest\n'
  printf 'OnestTnum-Variable.ttf is a changed copy of Onest with the family name "Onest Tnum" and only the Basic Latin characters.\n\n'
  cat app/ui/fonts/OFL-Onest.txt
  printf '\n================================================================================\n'
  printf 'SIL Open Font License 1.1\nUsed by: the font Geist Mono\n\n'
  cat app/ui/fonts/OFL-Geist.txt
  printf '\n================================================================================\n'
  printf 'ISC License\nUsed by: the icons of Lucide\n\n'
  cat app/licenses/LICENSE-lucide.txt
  printf '\n================================================================================\n'
  printf 'MIT License\nUsed by: the list of common passwords from SecLists\n\n'
  cat core/data/LICENSE-SecLists.txt
} >>"$out"
echo "$out"
