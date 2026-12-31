# Vaultly website

Source for <https://usevaultly.dev>: the landing page, CLI and Platform
quickstarts, and the security, compare, pricing and changelog pages. The site
is a native Blood package that exports static HTML, CSS and browser assets to
`build/blood/site` for Cloudflare Pages.

## Browser preferences

Theme changes apply to other tabs on the same origin. The homepage demo
stops automatic playback when the browser requests reduced motion. You can
still choose a specific example or press Play to run the animation.

## Guide progress

The docs, self-hosted and Cloudflare setup guides each have a checklist.
Check off steps manually. Reset clears only the current guide. The browser
stores step IDs locally and other tabs on the same origin receive updates.
If storage is blocked, progress lasts until the page closes or reloads.
Changing the ordered step IDs starts a new checklist. Checking a step does
not run a command or verify a deployment.

## Build and verify

Install the pinned Blood SDK with the repository helper and put it on PATH,
together with LLVM 21 and Binaryen for the browser controls:

```bash
work=$(mktemp -d)
python3 ../../scripts/blood/sdk.py "$work/sdk"
export PATH="$work/sdk:/usr/lib/llvm-21/bin:$PATH"
export BLOOD_CC="$(command -v clang-21)"
export BLOOD_WASM_LD="$(command -v wasm-ld)"
bash blood/build.sh
```

`blood/build.sh` builds the controls state machine to WebAssembly, compiles it
to `assets/controls.mjs` with `wasm2js` (the Pages CSP does not permit runtime
WebAssembly compilation), builds the website exporter, and validates the
staged export with `scripts/check-export.mjs`. The validated site is placed in
`build/blood/site`. Set `VAULTLY_RELEASE_TAG=vX.Y.Z` to render the released
installer guide instead of the source-build guide.

Run the exported site in Chrome with the browser test package:

```bash
npm ci --prefix scripts/browser
CHROME_BIN=/usr/bin/google-chrome npm --prefix scripts/browser test -- \
  "$PWD/build/blood/site"
```

The browser test checks route renders, the security headers, theme persistence
and sync, clipboard fallback, guide progress sync and reduced-motion playback.

For a local Pages preview, install the pinned Wrangler once with
`npm ci --prefix ../platform`. Run `npm --prefix ../platform exec -- wrangler
pages dev build/blood/site` after building. The preview loads the same export
and routing files that Cloudflare serves. The export check matches the sitemap
and canonical URLs against the public routes, verifies local links, fragment
targets and static assets, and checks the Pages rewrite for
`/.well-known/security.txt`. It also verifies the security files and installer
against their Blood-owned sources and exercises the inline theme script with
saved, absent, invalid and inaccessible preferences.

## Layout

- `blood/main.blood`: export entry point, metadata, routing and asset copy.
- `blood/layout.blood`, `blood/components.blood`, `blood/tiles.blood`,
  `blood/icons.blood`: shared page structure and markup.
- `blood/content.blood`, `blood/guides.blood`, `blood/demo.blood`,
  `blood/tools.blood`: page content and interactive data.
- `blood/templates/`: HTML partials, structured data and vendored licenses.
- `blood/public/`: Cloudflare Pages headers, redirects, installer, security.txt,
  llms.txt, logo, Open Graph image and hero asset.
- `blood/vendor/` contains the font, license texts and Tailwind preflight.
  The compiled controls go to `build/blood/`.
- `blood/base.css`, `blood/launch.css`: site styles. Every colour is a token
  with a light and a dark value; check both themes when adding one.
- `blood/export-contract.mjs`: shared route table, canonical host, theme key
  and inline theme boot script used by export and browser checks.
- `blood/browser.mjs` binds DOM events, storage, clipboard and timers to
  the compiled controls through the [shared bridge](../../packages/wasm/bridge.mjs).
- `controls/` defines theme changes, demo playback and the v1 guide progress
  format in Blood. The script that runs before first paint and the interactive
  controls share the theme key and accepted values. The site builder validates
  the step IDs and uses the same storage key as the browser.
- `scripts/check-export.mjs`: Blood export validator.
- `scripts/browser/site.mjs`: Playwright test for the exported site.

## Deploy

The `deploy-web` GitHub workflow builds the Blood package and uploads
`build/blood/site` to the `vaultly-web` Pages project. `website-ci.yml` builds
and verifies the same export on every change.
