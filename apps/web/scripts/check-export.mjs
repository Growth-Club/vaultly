// Validate the artifact that the Blood exporter stages for the Pages release
// job. A successful render alone does not guarantee that every public asset
// made the export.
import { strict as assert } from "node:assert";
import { readFileSync, statSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { runInNewContext } from "node:vm";
import { ROUTES, SITE_URL, THEME_KEY, THEME_SCRIPT } from "../blood/export-contract.mjs";

const root = process.env.VAULTLY_SITE_STAGE ?? fileURLToPath(new URL("../build/blood/site/", import.meta.url));
const assets = /(?:href|src)="(\/assets\/[^"]+)"/g;
function requireFile(relative) {
  const path = join(root, relative);
  const info = statSync(path);
  assert(info.isFile() && info.size > 0, `Missing or empty Pages asset: ${relative}`);
  return path;
}

// Keep the expected files explicit so deleting a source asset and its copy
// cannot make a broken release pass.
const publicFiles = [
  "_headers", "_redirects", "install.sh", "security.txt",
  "llms.txt", "logo.svg", "og.png", "vault-assembly.webp",
];
for (const name of publicFiles) {
  const original = readFileSync(new URL(`../blood/public/${name}`, import.meta.url));
  assert(original.equals(readFileSync(requireFile(name))), `Pages asset changed: ${name}`);
}
requireFile("404.html");
const robots = readFileSync(requireFile("robots.txt"), "utf8");
assert(robots.split(/\r?\n/).includes(`Sitemap: ${SITE_URL}/sitemap.xml`), "Missing canonical sitemap in robots.txt");
const guideKeys = new Set();
const sitemap = readFileSync(requireFile("sitemap.xml"), "utf8");
const pages = [...sitemap.matchAll(/<loc>([^<]+)<\/loc>/g)].map(([, url]) => new URL(url));
assert.deepEqual(
  pages.map((page) => page.href).sort(),
  ROUTES.map((path) => new URL(path, SITE_URL).href).sort(),
  "The sitemap must contain each public route once, on the canonical host",
);
const redirects = readFileSync(requireFile("_redirects"), "utf8");
assert.match(redirects, /^\/\.well-known\/security\.txt\s+\/security\.txt\s+200\s*$/m);
// The staged _headers was already byte-compared against the source above.
// Assert its security directives so a weakened CSP cannot ship unnoticed.
// 'unsafe-inline' is a documented exception (inline pre-paint script and
// inline styles, no static-hosting nonce); 'unsafe-eval' must stay absent.
const headers = readFileSync(requireFile("_headers"), "utf8");
const csp = headers.match(/^\s*Content-Security-Policy:\s*(.+)$/m)?.[1];
assert(csp, "Missing Content-Security-Policy in _headers");
assert(!csp.includes("'unsafe-eval'"), "CSP must not allow 'unsafe-eval'");
for (const directive of [
  "default-src 'self'",
  "script-src 'self' 'unsafe-inline'",
  "style-src 'self' 'unsafe-inline'",
  "object-src 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "frame-ancestors 'none'",
  "upgrade-insecure-requests",
]) assert(csp.includes(directive), `CSP missing directive: ${directive}`);
assert.match(headers, /^\s*Strict-Transport-Security:\s*max-age=\d+;\s*includeSubDomains\s*$/m, "Missing HSTS in _headers");
assert.match(headers, /^\s*X-Frame-Options:\s*DENY\s*$/m, "Missing X-Frame-Options: DENY in _headers");
const documents = new Map();
const links = [];
const checked = new Set();
// Exercise the actual staged modules, including the Binaryen output. A
// successful native test does not establish that this pair works in JS.
const { bridge } = await import(pathToFileURL(requireFile("assets/bridge.mjs")));
const controls = await import(pathToFileURL(requireFile("assets/controls.mjs")));
const data = bridge(() => controls);
assert.equal(data.call("theme_key", [], 16), THEME_KEY);
// The inline initializer runs before the controls on every static route.
// Verify storage failures and unusable values leave the system theme intact.
for (const saved of ["dark", "light", null, "unknown", new Error("Storage denied")]) {
  const dataset = {};
  const localStorage = {
    getItem(key) {
      if (saved instanceof Error) throw saved;
      return key === THEME_KEY ? saved : null;
    },
  };
  runInNewContext(THEME_SCRIPT, { document: { documentElement: { dataset } }, localStorage });
  assert.equal(dataset.theme, saved === "light" || saved === "dark" ? saved : undefined);
  const value = typeof saved === "string" ? saved : "";
  for (const dark of [0, 1]) {
    assert.equal(data.call("theme_value", [value, 0, dark], 16), dataset.theme ?? "");
  }
}
for (const page of pages) {
  assert(page.pathname.endsWith("/"), `Expected a static directory route: ${page.pathname}`);
  const html = readFileSync(requireFile(join(page.pathname, "index.html")), "utf8");
  if (html.includes('class="command"')) {
    for (const id of ["copy-success", "copy-manual"]) {
      assert.equal(html.split(`<template id="${id}">`).length, 2, `Missing or duplicate ${id} on ${page.pathname}`);
    }
  }
  if (["/docs/", "/self-hosted/", "/self-hosted/cloudflare/"].includes(page.pathname)) {
    const checklist = html.match(/<div class="guide-progress" data-progress-key="([^"]+)">([\s\S]*?)<\/ol>/);
    assert(checklist, `Missing guide checklist on ${page.pathname}`);
    const [, key, progress] = checklist;
    const steps = [...html.matchAll(/<li id="([^"]+)">/g)].map(match => match[1]);
    assert(steps.length > 0);
    assert.equal(new Set(steps).size, steps.length, `Duplicate step on ${page.pathname}`);
    assert(steps.every(id => /^[a-z0-9-]+$/.test(id)), `Invalid checklist step ID on ${page.pathname}`);
    assert.equal(key, "vaultly-guide:v1:" + steps.join("/"), `Wrong checklist storage key on ${page.pathname}`);
    assert(!guideKeys.has(key), `Shared checklist storage key on ${page.pathname}`);
    guideKeys.add(key);
    // Every exported step must survive an actual save and reload through
    // the compiled controls, including the final step of the longest guide.
    let marks = 0;
    for (const [i, id] of steps.entries()) {
      marks = controls.toggle(marks, i);
      const saved = data.call("guide_save", [key, marks, i], Buffer.byteLength(key));
      assert.equal(saved, steps.slice(0, i + 1).join(","), `Saving guide step ${id}`);
      assert.equal(data.call("guide_load", [key, saved]), marks, `Reloading guide step ${id}`);
    }
    assert.deepEqual([...progress.matchAll(/href="#([^"]+)"/g)].map(match => match[1]), steps);
    assert.equal(progress.match(/type="checkbox"/g)?.length, steps.length);
    assert(html.includes(`<span data-count>0</span> of <!-- -->${steps.length}<!-- --> complete`));
    assert(html.includes(`aria-label="Guide progress" value="0" max="${steps.length}"`));
  }
  const head = html.split("</head>")[0];
  assert(head.includes(`<script>${THEME_SCRIPT}</script>`), `Missing theme initialization in ${page.pathname}`);
  assert(head.includes(`<meta property="og:url" content="${page.href}"`), `Wrong share URL on ${page.pathname}`);
  assert(head.includes(`<meta property="og:image" content="${SITE_URL}/og.png"`), `Missing Open Graph image on ${page.pathname}`);
  assert(head.includes(`<meta name="twitter:image" content="${SITE_URL}/og.png"`), `Missing card image on ${page.pathname}`);
  assert(head.includes('<link rel="icon" href="/logo.svg"'), `Missing icon on ${page.pathname}`);
  const canonical = [...html.matchAll(/<link\s+rel="canonical"\s+href="([^"]+)"/g)];
  assert.deepEqual(canonical.map((match) => match[1]), [page.href], `Canonical URL for ${page.pathname}`);
  documents.set(page.pathname, new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((match) => match[1])));
  for (const [, href] of html.matchAll(/<a\s[^>]*?\bhref="([^"]*)"/g)) {
    const target = new URL(href, page);
    if (target.origin === page.origin) links.push({ page, target });
  }
  for (const [, asset] of html.matchAll(assets)) {
    const path = new URL(asset, page).pathname;
    if (!checked.has(path)) requireFile(path);
    checked.add(path);
  }
}
for (const { page, target } of links) {
  const ids = documents.get(target.pathname);
  if (!ids) {
    // Pages serves security.txt at the well-known path via the rewrite checked above.
    requireFile(target.pathname === "/.well-known/security.txt" ? "security.txt" : target.pathname);
  } else if (target.hash) {
    assert(ids.has(decodeURIComponent(target.hash.slice(1))), `Broken link from ${page.pathname} to ${target.href}`);
  }
}
assert.equal(guideKeys.size, 3, "Expected three independent setup guides");
assert(checked.size > 0, "No static assets found");
requireFile("assets/albert-sans.woff2");
console.log(`Verified ${pages.length} Pages routes, ${checked.size} referenced assets and ${links.length} local links`);
