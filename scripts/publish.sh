#!/usr/bin/env bash
set -euo pipefail

# Publishes all 5 standalone SDK crates to crates.io.
# Only workbench-sandbox depends on workbench-appcontainer; the other 3 have zero workspace dependencies.
CRATES=(
  workbench-appcontainer
  workbench-sandbox
  workbench-computer
  workbench-browser
  workbench-programs
)

for crate in "${CRATES[@]}"; do
  echo "=== Publishing $crate ==="
  cargo publish -p "$crate" "$@"
done
