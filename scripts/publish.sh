#!/usr/bin/env bash
set -euo pipefail

# Publishes all 6 standalone SDK crates to crates.io.
# Only workbench-sandbox depends on workbench-appcontainer; the other 4 have zero workspace dependencies.
CRATES=(
  workbench-appcontainer
  workbench-sandbox
  workbench-computer
  workbench-browser
  workbench-programs
  workbench-mcp
)

for crate in "${CRATES[@]}"; do
  echo "=== Publishing $crate ==="
  cargo publish -p "$crate" "$@"
done
