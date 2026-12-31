# Vaultly website agent notes

The website is implemented entirely in Blood under `blood/`, with browser
controls in `controls/` and template/CSS/public assets owned by the Blood
package. Do not add a second renderer or vendor a reference site.

- `blood/main.blood` exports HTML, CSS, scripts, sitemap and robots files.
- `blood/guides.blood` and `blood/content.blood` hold user-facing copy.
- `blood/export-contract.mjs` is the shared route list and theme contract.
- `scripts/check-export.mjs` validates the staged export before publication.
- `scripts/browser/site.mjs` exercises the exported site in Chrome.

Build with the pinned Blood SDK on PATH:

```bash
bash blood/build.sh
```

The output is written to `build/blood/site`. The Pages project reads that
directory, and `apps/web/scripts/check-export.mjs` verifies every public asset,
route, canonical URL, local link and browser asset before the build succeeds.
The pages must describe only behaviour the released CLI has; check the
repository `AGENTS.md` and `apps/cli/docs/` before changing the agent contract
or security copy.
