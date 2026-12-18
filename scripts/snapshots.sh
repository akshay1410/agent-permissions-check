#!/usr/bin/env bash
# Takes the screenshots used on the Examples page, in light and dark, with headless Chrome.
# Usage: npm run build:site && npm run snapshots
# Set CHROME to the browser binary if it is not found.
set -euo pipefail

cd "$(dirname "$0")/.."

if [ -z "${CHROME:-}" ]; then
  for candidate in \
    "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome" \
    "/Applications/Chromium.app/Contents/MacOS/Chromium" \
    "$(command -v google-chrome || true)" \
    "$(command -v chromium || true)" \
    "$(command -v chromium-browser || true)"; do
    if [ -n "$candidate" ] && [ -x "$candidate" ]; then CHROME="$candidate"; break; fi
  done
fi
[ -n "${CHROME:-}" ] || { echo "Chrome not found. Set CHROME to the browser path." >&2; exit 2; }
[ -f site/app.js ] || { echo "Run npm run build:site first." >&2; exit 2; }

mkdir -p site/img
root="file://$PWD/site"
width=1200

# name, page, hash, height
shoot() {
  local name="$1" page="$2" hash="$3" height="$4"
  for theme in light dark; do
    "$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
      --window-size="$width,$height" --virtual-time-budget=4000 \
      --screenshot="site/img/$name-$theme.png" \
      "$root/$page/index.html?theme=$theme#$hash" >/dev/null 2>&1
    echo "site/img/$name-$theme.png"
  done
}

shoot check-risky check risky 1180
shoot check-annotated check risky-annotated 1180
shoot check-careful check careful 1180
shoot check-token check token-example 1180

# Social preview image and touch icon (the sources are in scripts/brand)
"$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
  --window-size=1200,630 --screenshot=site/og.png "file://$PWD/scripts/brand/og.html" >/dev/null 2>&1
echo "site/og.png"
"$CHROME" --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 \
  --window-size=180,180 --screenshot=site/apple-touch-icon.png "file://$PWD/scripts/brand/touch-icon.html" >/dev/null 2>&1
echo "site/apple-touch-icon.png"
