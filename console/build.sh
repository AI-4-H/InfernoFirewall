#!/usr/bin/env bash
# Build the console and copy the three files the gateway embeds into
# crates/fw-console/assets/. Run this after changing anything under console/
# and commit the result; building the gateway itself needs no Node.
set -euo pipefail
cd "$(dirname "$0")"
npm ci --no-audit --no-fund
npm run build
out=../crates/fw-console/assets
mkdir -p "$out"
cp dist/index.html "$out/index.html"
cp dist/app.js "$out/app.js"
cp dist/app.css "$out/app.css"
ls -l "$out"
