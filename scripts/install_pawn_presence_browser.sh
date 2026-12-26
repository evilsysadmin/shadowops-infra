#!/usr/bin/env bash
# Isolated fixture browser; same dependency install in offline PR and live jobs.
set -euo pipefail
case "${1:-}" in
  dependencies|browser) mode=$1 ;;
  *) echo 'Expected dependencies or browser' >&2; exit 2 ;;
esac
test "$#" -eq 1
cd "$(dirname "$0")/../portal"
# The portal tracks exact direct versions, not a package-lock.json.
npm install --ignore-scripts --no-audit --no-fund --package-lock=false
node -e 'const p=require("./package.json").devDependencies["@playwright/test"]; if(!/^\d+\.\d+\.\d+$/.test(p)||require("@playwright/test/package.json").version!==p) throw Error("Playwright version differs from exact portal declaration"); console.log("PAWN_BROWSER_DEPENDENCIES_READY version="+p)'
if [ "$mode" = browser ]; then
  # Same ephemeral Ubuntu mirror fix as the existing portal Chromium CI.
  if test -f /etc/apt/sources.list.d/ubuntu.sources; then
    sudo sed -i 's|azure.archive.ubuntu.com|archive.ubuntu.com|g' /etc/apt/sources.list.d/ubuntu.sources
  fi
  if test -f /etc/apt-mirrors.txt; then
    sudo sed -i 's|azure.archive.ubuntu.com|archive.ubuntu.com|g' /etc/apt-mirrors.txt
  fi
  ./node_modules/.bin/playwright install --with-deps chromium
fi
