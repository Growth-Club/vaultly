// Exercise a built Blood static site under the real Pages headers. All HTTP
// requests hit this route handler, so external links and third-party scripts
// stay offline.
import assert from "node:assert/strict";
import { existsSync, readFileSync } from "node:fs";
import { dirname, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";
import { ROUTES, SITE_URL } from "../../blood/export-contract.mjs";

const root = resolve(dirname(fileURLToPath(import.meta.url)), "../..");
const site = resolve(process.argv[2] ?? resolve(root, "build/blood/site"));
const reference = process.argv[3] ? resolve(process.argv[3]) : undefined;
const origin = "https://website.test";
const issues = [];
const browser = await chromium.launch({
  executablePath: process.env.CHROME_BIN ?? "/usr/bin/google-chrome",
  env: { HOME: process.env.HOME, PATH: process.env.PATH },
  chromiumSandbox: true,
});

async function serve(siteRoot, options) {
  const context = await browser.newContext({ serviceWorkers: "block", reducedMotion: "reduce", ...options });
  const headers = Object.fromEntries(readFileSync(resolve(siteRoot, "_headers"), "utf8")
    .split("\n/*\n")[1].split("\n\n")[0].split("\n")
    .map((line) => line.trim().split(/: (.*)/).slice(0, 2)));
  await context.route("**/*", async (route) => {
    const url = new URL(route.request().url());
    if (url.origin !== origin) return route.abort();
    const path = url.pathname === "/.well-known/security.txt" ? "/security.txt" : url.pathname;
    const file = resolve(siteRoot, "." + path + (url.pathname.endsWith("/") ? "index.html" : ""));
    // The archived static export may probe for optional App Router metadata.
    if (siteRoot === reference && /\/__next\.[^/]+\.txt$/.test(path) && !existsSync(file)) {
      return route.fulfill({ status: 204 });
    }
    if (!file.startsWith(siteRoot + sep) || !existsSync(file)) {
      issues.push("missing " + url.pathname);
      return route.fulfill({ status: 404, body: "" });
    }
    return route.fulfill({ path: file, headers });
  });
  context.on("page", (page) => {
    page.on("pageerror", (error) => issues.push(error.message));
    page.on("console", (item) => {
      if (item.type() === "error") issues.push(item.text());
    });
  });
  return context;
}

async function visit(page, path) {
  await page.goto(origin + path, { waitUntil: "load" });
  await page.evaluate(() => document.fonts.ready);
  if (await page.locator(".guide-progress").count()) {
    await page.locator(".guide-progress input:enabled").first().waitFor({ timeout: 3000 });
  }
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
}

// Only the source-build instructions and the historical wording changed.
// Validate the complete text on those routes and compare pixels everywhere
// with unchanged copy. The archived export is built outside this checkout.
function expectedCopy(path, text) {
  if (path === "/changelog/") {
    const before = "Full Rust rewrite: CLI, MCP server, Cloudflare integration, deployment targets, D1/R2 bootstrap.";
    const after = "CLI, MCP server, Cloudflare integration, deployment targets, and D1/R2 bootstrap.";
    // Playwright quotes the original paragraph in YAML because it contains a colon.
    return text.replaceAll("First tagged release of the Rust port", "First tagged release")
      .replaceAll(JSON.stringify(before), after).replaceAll(before, after);
  }
  if (path === "/self-hosted/") {
    // The build context is the repository root.
    return text.replaceAll("docker build -t vaultly-platform .", "docker build -t vaultly-platform -f Dockerfile ../..");
  }
  if (path === "/self-hosted/cloudflare/") {
    return text.replaceAll("Node.js 22.12 or newer, and Wrangler access",
      "Node.js 22.19 or newer, the pinned Blood compiler with its WebAssembly linker, and Wrangler access");
  }
  if (path === "/docs/" && !process.env.VAULTLY_RELEASE_TAG) {
    return text.replaceAll("a macOS or Linux desktop with Git and Rust 1.89 or newer",
      "a macOS or Linux desktop with Git, Python 3.12 or newer, curl, Clang and the other build tools the repository documents")
      .replaceAll("Build the CLI from the public repository. Cargo installs the executable in its bin directory, usually ~/.cargo/bin.",
        "Build the CLI from the public repository with the pinned Blood toolchain. The source installer downloads the pinned SDK, compiles the release binary and installs it in ~/.local/bin.")
      .replaceAll("cargo +stable install --locked --path apps/cli/rust/crates/vaultly", "bash apps/cli/install.sh");
  }
  return text;
}

async function snapshot(page, path, scripts) {
  if (scripts) await visit(page, path);
  else {
    await page.goto(origin + path, { waitUntil: "load" });
    await page.evaluate(() => document.fonts.ready);
  }
  const info = await page.evaluate(() => {
    const all = (selector) => Array.from(document.querySelectorAll(selector));
    const meta = all('meta[name]:not([name="next-size-adjust"]),meta[property]').map((node) =>
      [node.getAttribute("name") ?? node.getAttribute("property"), node.content]).sort();
    return {
      title: document.title, meta,
      canonical: document.querySelector('link[rel="canonical"]')?.href,
      schema: JSON.parse(document.querySelector('[type="application/ld+json"]').textContent),
      content: document.body.innerText.replace(/\s+/g, " ").trim(),
      links: all("a").map((node) => [node.getAttribute("href"), node.textContent]),
      code: all("pre").map((node) => node.textContent),
      ids: all("main [id]:not(template)").map((node) => node.id),
      controls: all("button,input,progress").map((node) =>
        [node.localName, node.getAttribute("aria-label"), node.textContent, node.disabled]),
    };
  });
  const aria = await Promise.all(["header", "main", "footer"].map((tag) =>
    page.locator("body > " + tag).ariaSnapshot()));
  const png = await page.screenshot({ fullPage: true, animations: "disabled" });
  return { info, aria, png };
}

async function compareSites(reference, current) {
  const asset = (base, file) => readFileSync(resolve(base, file));
  // install.sh also verifies the installer's provenance now. install-ci.yml
  // runs it, and shellcheck reads it.
  for (const file of ["_redirects", "security.txt", "logo.svg", "og.png",
    "vault-assembly.webp", "robots.txt", "sitemap.xml"]) {
    assert(asset(current, file).equals(asset(reference, file)), "Asset changed " + file);
  }
  const headers = (base) => asset(base, "_headers").toString().split("\n").filter((s) => s && !s.startsWith("#"));
  assert.deepEqual(headers(current), headers(reference));
  assert.equal(asset(current, "llms.txt").toString(), asset(reference, "llms.txt").toString()
    .replace("a Rust command line program", "a native command line program"));
  let renders = 0, pixels = 0;
  const screens = [[1440, 960, "light"], [390, 844, "dark"], [920, 840, "dark", false]];
  if (process.env.VAULTLY_EXTENDED_VIEWS === "1") {
    screens.push([320, 568, "light"], [768, 1024, "dark"], [1024, 768, "light"], [1920, 1080, "dark"]);
  }
  for (const [width, height, colorScheme, javaScriptEnabled = true] of screens) {
    const contexts = await Promise.all([reference, current].map((dir) =>
      serve(dir, { viewport: { width, height }, colorScheme, javaScriptEnabled })));
    const pages = await Promise.all(contexts.map((context) => context.newPage()));
    for (const path of [...ROUTES, "/404.html"]) {
      const [a, b] = await Promise.all(pages.map((page) => snapshot(page, path, javaScriptEnabled)));
      const text = expectedCopy(path, a.info.content);
      const expected = { ...a.info, content: text, code: a.info.code.map((item) => expectedCopy(path, item)) };
      for (const field in expected) {
        assert.deepEqual(b.info[field], expected[field], [path, width, field].join(" "));
      }
      assert.deepEqual(b.aria, a.aria.map((item) => expectedCopy(path, item)), [path, width, "accessibility"].join(" "));
      if (a.info.content === text) {
        assert(a.png.equals(b.png), [path, width, "differs visually"].join(" "));
        pixels++;
      }
      renders++;
    }
    await Promise.all(contexts.map((context) => context.close()));
  }
  console.log("Compared", renders, "renders,", renders * 3, "accessibility trees and", pixels, "unchanged full-page images");
}

async function checkPages(root) {
  const context = await serve(root, { viewport: { width: 1440, height: 960 }, colorScheme: "light" });
  const page = await context.newPage();
  for (const path of [...ROUTES, "/404.html"]) {
    await visit(page, path);
    const info = await page.evaluate(() => ({
      title: document.title,
      canonical: document.querySelector('link[rel="canonical"]')?.href,
      schema: JSON.parse(document.querySelector('[type="application/ld+json"]').textContent),
      content: document.body.innerText.replace(/\s+/g, " ").trim(),
      controls: document.querySelectorAll("button,input,progress").length,
    }));
    assert(info.title, `Missing title on ${path}`);
    assert(info.content.length > 40, `Missing content on ${path}`);
    assert(info.schema, `Missing structured data on ${path}`);
    if (path !== "/404.html") assert.equal(info.canonical, SITE_URL + path);
  }
  assert((await page.locator("html").getAttribute("data-theme")) === null);
  await context.close();
  console.log("Checked", ROUTES.length + 1, "route renders");
}

async function interactions(root) {
  const context = await serve(root, { colorScheme: "light" });
  await context.addInitScript(() => {
    window.copied = "";
    Object.defineProperty(navigator, "clipboard", { value: {
      writeText: async (code) => {
        if (window.rejectCopy) throw new Error("clipboard blocked");
        window.copied = code;
      },
    } });
  });
  const page = await context.newPage();
  page.setDefaultTimeout(4000);
  await visit(page, "/docs/");
  const toggle = page.locator(".theme-toggle");
  await toggle.focus();
  await page.keyboard.press("Enter");
  assert.equal(await page.evaluate(() => localStorage.getItem("theme")), "dark");
  await page.reload();
  assert.equal(await page.locator("html").getAttribute("data-theme"), "dark");
  await page.locator(".guide-progress input:enabled").first().waitFor();
  await toggle.click();
  assert.equal(await page.evaluate(() => localStorage.getItem("theme")), null);
  assert.equal(await page.locator("html").getAttribute("data-theme"), null);

  const copy = page.locator(".command button").first();
  const code = await page.locator(".command code").first().textContent();
  await copy.click();
  await page.getByText("Copied", { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.copied), code);
  await page.evaluate(() => { window.rejectCopy = true; });
  await copy.click();
  await page.getByText("Copy selection manually", { exact: true }).waitFor();
  assert.equal(await page.evaluate(() => window.getSelection().toString()), code);

  const boxes = page.locator(".guide-progress input");
  const progress = () => page.evaluate(() => localStorage.getItem("vaultly-guide:v1:install/initialize/sample-key/connect"));
  await boxes.nth(2).check();
  await boxes.nth(0).check();
  assert.equal(await page.locator('.guide-summary [role="status"]').innerText(), "2 of 4 complete");
  assert.equal(await progress(), "sample-key,install");
  await boxes.nth(1).check();
  assert.equal(await progress(), "install,sample-key,initialize");
  await boxes.nth(0).uncheck();
  assert.equal(await progress(), "initialize,sample-key");
  const other = await context.newPage();
  await visit(other, "/docs/");
  assert.equal(await other.locator(".guide-progress progress").getAttribute("value"), "2");
  await other.locator(".guide-summary button").click();
  await page.getByText("0 of 4 complete", { exact: true }).waitFor();
  assert.equal(await progress(), null);
  await boxes.nth(0).check();
  await visit(page, "/self-hosted/");
  assert.equal(await boxes.first().isChecked(), false);
  await visit(page, "/docs/");
  assert.equal(await boxes.first().isChecked(), true);
  // Reading saved steps can succeed even when the next write exceeds quota.
  // The in-memory selection should survive until writing succeeds again.
  await page.evaluate(() => {
    const original = Storage.prototype.setItem;
    Storage.prototype.setItem = function (key, value) {
      if (key.startsWith("vaultly-guide:")) {
        Storage.prototype.setItem = original;
        throw new DOMException("Browser storage full", "QuotaExceededError");
      }
      return original.call(this, key, value);
    };
  });
  await boxes.nth(2).check();
  await page.getByText("Progress lasts until you leave this page.", { exact: true }).waitFor();
  assert.equal(await progress(), "install");
  assert.equal(await page.locator(".guide-progress progress").getAttribute("value"), "2");
  await boxes.nth(1).check();
  await page.getByText("Saved in this browser.", { exact: true }).waitFor();
  assert.equal(await progress(), "install,sample-key,initialize");
  await other.getByText("3 of 4 complete", { exact: true }).waitFor();
  await other.close();

  await page.clock.install();
  await visit(page, "/");
  const tabs = page.locator(".demo-bar [aria-pressed]");
  const control = page.locator(".demo-play");
  await page.locator('.hero-stage[data-playing="true"]').waitFor();
  // A reduced-motion preference at the first deadline stops playback.
  // Changing the preference later must not start a new timer on its own.
  await page.clock.fastForward(4000);
  assert.equal(await page.locator(".demo-call code").textContent(), "cf_health");
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  await page.clock.fastForward(4000);
  assert.equal(await page.locator(".demo-call code").textContent(), "cf_health");
  await page.emulateMedia({ reducedMotion: "reduce" });
  for (const [index, call] of ["cf_health", "deploy_target", "vault_export_encrypted"].entries()) {
    await tabs.nth(index).click();
    assert.equal(await page.locator(".demo-call code").textContent(), call);
    assert.equal(await control.getAttribute("aria-label"), "Play the animation");
    assert.equal(await page.locator(".demo-steps .shown").count(), 4);
    assert.equal(await page.locator(".demo-result.denied").count(), index === 2 ? 1 : 0);
    assert.equal(await page.locator(".demo-steps .switch-on").count(), index === 2 ? 0 : 1);
  }
  await control.click();
  assert.equal(await control.getAttribute("aria-label"), "Pause the animation");
  await control.click();
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  await control.click();
  for (const [index, call] of ["cf_health", "deploy_target", "vault_export_encrypted"].entries()) {
    for (let step = 1; step <= 5; step++) {
      await page.clock.fastForward(step === 1 ? 3600 : 950);
      await page.locator(".demo-call code").filter({ hasText: call }).waitFor();
      const visible = Math.min(step, 4);
      await page.locator(".demo-steps .shown").nth(visible - 1).waitFor({ state: "attached" });
      if (step === 5) await page.locator(".demo-result.shown").waitFor({ state: "attached" });
      assert.equal(await page.locator(".demo-steps .shown").count(), visible);
      assert.equal(await page.locator(".demo-steps .switch-on").count(), index !== 2 && step >= 2 ? 1 : 0);
      assert.equal(await page.locator(".demo-result.shown").count(), step === 5 ? 1 : 0);
    }
  }
  await control.click();
  await context.close();

  const blocked = await serve(root, { colorScheme: "dark" });
  await blocked.addInitScript(() => {
    Object.defineProperty(window, "localStorage", { get() { throw new Error("denied"); } });
  });
  const ephemeral = await blocked.newPage();
  await visit(ephemeral, "/self-hosted/cloudflare/");
  await ephemeral.locator(".guide-progress input").first().check();
  assert.equal(await ephemeral.locator('.guide-summary [role="status"]').innerText(), "1 of 4 complete");
  assert.equal(await ephemeral.locator(".guide-storage").innerText(), "Progress lasts until you leave this page.");
  await ephemeral.locator(".theme-toggle").click();
  assert.equal(await ephemeral.locator("html").getAttribute("data-theme"), "light");
  await blocked.close();
}

async function preferenceChanges() {
  const context = await serve(site, { colorScheme: "light" });
  context.setDefaultTimeout(4000);
  const page = await context.newPage();
  const other = await context.newPage();
  await Promise.all([visit(page, "/docs/"), visit(other, "/docs/")]);
  const boxes = ".guide-progress input";
  await page.locator(boxes).first().check();
  await other.getByText("1 of 4 complete", { exact: true }).waitFor();
  await page.locator(".theme-toggle").click();
  await other.locator('html[data-theme="dark"]').waitFor();
  await other.locator(".theme-toggle").click();
  await page.locator("html:not([data-theme])").waitFor();
  assert(await page.locator(boxes).first().isChecked());

  // Simulate a restored page whose first storage read fails. It should
  // retain the previous selection and accept the next successful sync.
  await page.evaluate(() => {
    const original = Storage.prototype.getItem;
    Storage.prototype.getItem = function (key) {
      if (key.startsWith("vaultly-guide:")) {
        Storage.prototype.getItem = original;
        throw new DOMException("Storage unavailable", "SecurityError");
      }
      return original.call(this, key);
    };
    window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true }));
  });
  assert(await page.locator(boxes).first().isChecked());
  await other.locator(boxes).nth(1).check();
  await page.getByText("2 of 4 complete", { exact: true }).waitFor();
  // A reset can fail even when the browser still permits reads. The empty
  // local selection must survive a new storage event and a bfcache restore.
  await page.evaluate(() => {
    const remove = Storage.prototype.removeItem;
    Storage.prototype.removeItem = function () {
      Storage.prototype.removeItem = remove;
      throw new DOMException("Storage unavailable", "SecurityError");
    };
  });
  await page.locator(".guide-summary button").click();
  await page.getByText("Progress lasts until you leave this page.", { exact: true }).waitFor();
  await other.locator(boxes).nth(2).check();
  await page.evaluate(() => window.dispatchEvent(new PageTransitionEvent("pageshow", { persisted: true })));
  assert.equal(await page.locator(".guide-progress input:checked").count(), 0);
  await page.locator(boxes).last().check();
  await other.getByText("1 of 4 complete", { exact: true }).waitFor();
  assert(await other.locator(boxes).last().isChecked());
  // An older client may leave repeated or obsolete IDs. They never count
  // twice and are removed on the next successful write.
  await other.evaluate(() => {
    const key = document.querySelector(".guide-progress").dataset.progressKey;
    localStorage.setItem(key, "install,obsolete,install,,sample-key");
  });
  await page.getByText("2 of 4 complete", { exact: true }).waitFor();
  await page.locator(boxes).nth(1).check();
  const stored = await page.evaluate(() =>
    localStorage.getItem(document.querySelector(".guide-progress").dataset.progressKey));
  assert.equal(stored, "install,sample-key,initialize");
  await other.locator(".theme-toggle").click();
  await page.locator('html[data-theme="dark"]').waitFor();
  await other.evaluate(() => localStorage.clear());
  await page.locator("html:not([data-theme])").waitFor();
  await page.getByText("0 of 4 complete", { exact: true }).waitFor();
  await other.close();

  await page.clock.install();
  await visit(page, "/");
  const control = page.locator(".demo-play");
  await page.locator('.hero-stage[data-playing="true"]').waitFor();
  await page.clock.fastForward(3600);
  assert.equal(await control.getAttribute("aria-label"), "Play the animation");
  assert.equal(await page.locator(".hero-stage").getAttribute("data-playing"), "false");
  // An explicit Play works with reduced motion. A hidden tab pauses its timer.
  await control.click();
  const setHidden = (hidden) => page.evaluate((value) => {
    Object.defineProperty(document, "hidden", { configurable: true, value });
    document.dispatchEvent(new Event("visibilitychange"));
  }, hidden);
  await setHidden(true);
  await page.clock.fastForward(4000);
  assert.equal(await page.locator(".demo-call code").textContent(), "cf_health");
  await setHidden(false);
  await page.clock.fastForward(3600);
  assert.equal(await page.locator(".demo-call code").textContent(), "deploy_target");
  // A subsequent change to reduced motion stops playback on a complete example.
  await page.emulateMedia({ reducedMotion: "no-preference" });
  await page.evaluate(() => new Promise((done) => requestAnimationFrame(() => requestAnimationFrame(done))));
  await page.emulateMedia({ reducedMotion: "reduce" });
  await page.locator('.demo-play[aria-label="Play the animation"]').waitFor();
  assert.equal(await page.locator(".demo-steps .shown").count(), 4);
  await page.clock.fastForward(4000);
  assert.equal(await page.locator(".demo-call code").textContent(), "deploy_target");
  await context.close();
}

try {
  if (reference) {
    await compareSites(reference, site);
    await interactions(reference);
  }
  await checkPages(site);
  await interactions(site);
  await preferenceChanges();
  console.log("Theme, clipboard, storage, guide sync and demo interactions passed");
  assert.deepEqual(issues, []);
} finally {
  await browser.close();
}
