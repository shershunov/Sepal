# On Windows, the program "just" runs the recipes with the bash of Git for Windows. A different
# "bash.exe" in the Windows PATH can start WSL.
set windows-shell := ["C:/Program Files/Git/bin/bash.exe", "-euo", "pipefail", "-c"]
set shell := ["bash", "-euo", "pipefail", "-c"]
# A file .env can set local values, for example the path of the text checker in STE_LINT.
set dotenv-load := true

# Show the recipes.
default:
    @just --list

# Run the full gate.
check:
    bash scripts/check.sh full

# Run one step of the gate, for example "clippy" or "private".
step name:
    bash scripts/check.sh {{name}}

# Start the application with a debug build.
run:
    cargo run -p sepal

# Write the release files to target/dist and check the binary for local paths and private terms.
release:
    bash scripts/release.sh

# Write the list of the third-party licenses of a release.
notices:
    bash scripts/notices.sh target/THIRD-PARTY-NOTICES.txt
