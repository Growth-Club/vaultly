# Vaultly website

Source for <https://usevaultly.dev>: the landing page, the CLI and
Platform quickstarts, and the security, compare, pricing and changelog pages.
It is a Next.js App Router site built as a static export (`output: "export"`)
and served by Cloudflare Pages.

## Guide progress

The docs, self-hosted and Cloudflare setup guides each have a checklist.
Check off steps manually. Reset clears only the current guide. The browser
stores step IDs locally and other tabs on the same origin receive updates.
If storage is blocked, progress lasts until the page closes or reloads.
Changing the ordered step IDs starts a new checklist. Checking a step does
not run a command or verify a deployment.

## Develop

Use Node.js 22.19 or newer and the committed lockfile.

```bash
npm ci
npm run dev      # http://localhost:3000
npm run lint
npm run typecheck
npm run build    # writes and verifies the static site in out/
```

For a local Pages preview, install the pinned Wrangler once with
`npm ci --prefix ../platform`. Run `npm start` here after building. The
preview loads the same export and routing files that Cloudflare serves.
The postbuild check matches the sitemap and canonical URLs against the public
routes, verifies local links, fragment targets and Next assets, and checks the
Pages rewrite for `/.well-known/security.txt`. It also compares the security
files and installer with their sources and exercises the inline theme script
with saved, absent, invalid and inaccessible preferences. Run
`npm run postbuild` to check an existing export.

`docs/page.tsx` shows the release installer when `VAULTLY_RELEASE_TAG` is set
to a `vX.Y.Z` tag at build time, and the build-from-source steps otherwise.

## Layout

- `src/app/layout.tsx`: shared metadata, skip link, navigation and footer.
- `src/app/**/page.tsx`: one file per route. Add new routes to `ROUTES` in
  `src/lib/site.ts` so they appear in the sitemap, and export metadata with
  `pageMetadata()` so each page gets its own canonical URL and social tags.
- `src/app/robots.ts`, `src/app/sitemap.ts`: generated as static files.
- `src/app/not-found.tsx`: exported as `out/404.html`, which Pages serves for
  unknown paths.
- `src/app/launch.css`: all site styles. `globals.css` only loads Tailwind's
  reset and the font stacks. Every colour is a token with a light and a dark
  value (`light-dark()`); check both themes when you add one.
- `src/lib/theme.ts`, `src/components/ThemeToggle.tsx`: the page follows the
  system theme. The button saves a choice in the browser, and a script in
  `<head>` applies it before the first paint.
- `src/components/Tiles.tsx`: the key-and-lock pattern. The homepage shows it
  large, and every other page only as a strip. `Logo.tsx` and
  `public/logo.svg` are the same drawing.
- `public/_headers`: Cloudflare Pages response headers (CSP, HSTS, frame and
  permissions policy, and `noindex` for the `pages.dev` aliases). The CSP allows
  inline scripts and styles because the static export inlines its hydration
  data, and the script with which Cloudflare Web Analytics counts visits. Keep
  every other source on `'self'`.
- `public/og.png`: the 1200×630 social preview image.

## Deploy

The `deploy-web` GitHub workflow builds this directory and uploads `out/` to
the `vaultly-web` Pages project. The site must describe only behaviour the
released CLI has; check the repository `AGENTS.md` and `apps/cli/docs/`
before changing the agent contract or security copy.
