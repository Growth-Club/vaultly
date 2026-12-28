// Exercise the dedicated Blood phone fixture with a new virtual authenticator.
// The fixture has no CLI argument parser and always creates its own store.
import assert from "node:assert/strict";
import { spawn } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { mkdtemp, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const executable = process.argv[2] ?? fileURLToPath(new URL("../../../cli/blood/target/phone-sim", import.meta.url));
const root = await mkdtemp(join(tmpdir(), "vaultly-phone-"));
const env = { HOME: root, TMPDIR: root, PATH: process.env.PATH };
const server = spawn(executable, [], { env, stdio: ["pipe", "pipe", "pipe"] });
const exited = once(server, "exit");
const lines = createInterface({ input: server.stdout })[Symbol.asyncIterator]();
const deadline = (promise, ms = 10000) => {
  let timer;
  return Promise.race([promise, new Promise((_, reject) => {
    timer = setTimeout(() => reject(new Error("Timed out")), ms);
  })]).finally(() => clearTimeout(timer));
};
let browser;
let stage = "launch";
let code = "";
server.stderr.on("data", (data) => {
  const kind = String(data).trim();
  if (/^[a-z_]{1,32}$/.test(kind)) code = kind;
});
try {
  const seed = randomBytes(32).toString("base64url");
  server.stdin.end(seed + "\n");
  const port = Number((await deadline(lines.next())).value);
  assert.ok(port > 0 && port < 65536);
  const origin = "http://localhost:" + port;
  const post = (op, body = {}) => fetch(origin + "/api/" + op, {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    signal: AbortSignal.timeout(5000),
  });
  stage = "pairing isolation";
  assert.equal((await post("start")).status, 400);
  assert.equal((await post("pair", { link: "" })).status, 400);
  const index = await fetch(origin + "/");
  assert.equal(index.headers.get("cache-control"), "no-store");
  assert.equal(index.headers.get("x-frame-options"), "DENY");
  assert.ok(index.headers.get("content-security-policy").includes("script-src 'self'"));
  stage = "virtual authenticator";
  browser = await chromium.launch({
    executablePath: process.env.CHROME_BIN ?? "/usr/bin/google-chrome",
    env, chromiumSandbox: true,
  });
  const context = await browser.newContext({ viewport: { width: 390, height: 840 }, serviceWorkers: "block" });
  await context.route("**/*", route => new URL(route.request().url()).origin === origin ?
    route.continue() : route.abort());
  const page = await context.newPage();
  page.setDefaultTimeout(5000);
  let errors = 0;
  page.on("pageerror", () => errors++);
  const cdp = await context.newCDPSession(page);
  await cdp.send("WebAuthn.enable");
  await cdp.send("WebAuthn.addVirtualAuthenticator", { options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true,
    isUserVerified: true, automaticPresenceSimulation: true,
  } });
  const button = (name, parent = page) => parent.getByRole("button", { name, exact: true });
  const card = (vault) => page.locator(".card").filter({ hasText: " on " + vault });
  stage = "make a passkey";
  await page.goto(origin + "/#pair=" + seed);
  assert.ok(page.url() === origin + "/");
  await page.locator("#name").fill("Disposable phone");
  await button("Make a passkey").click();
  await page.getByRole("heading", { name: "Paired", exact: true }).waitFor();
  assert.equal((await deadline(lines.next())).value, "ready");
  stage = "pairing ends";
  assert.equal((await post("pair", { link: seed })).status, 400);
  assert.equal((await post("requests")).status, 401);
  assert.equal((await post("open", { assertion: {} })).status, 400);
  assert.equal((await post("open", { padding: "x".repeat(32768) })).ok, false);
  stage = "offline and non-JSON error messages";
  await page.reload();
  await page.route(origin + "/api/start", route => route.abort(), { times: 1 });
  await button("Unlock").click();
  await page.getByText("Your computer does not answer. Is `vaultly phone serve` still running?", { exact: true }).waitFor();
  await page.route(origin + "/api/start", route => route.fulfill({ status: 503, body: "unavailable" }), { times: 1 });
  await button("Unlock").click();
  await page.getByText("Something went wrong.", { exact: true }).waitFor();
  stage = "unlock after retry";
  await button("Unlock").click();
  await card("first").waitFor();
  assert.equal(await page.locator(".card").count(), 3);
  assert.ok((await page.locator(".card h2").first().innerText()).endsWith(" on third"));
  assert.equal(await page.locator("blockquote em").count(), 0);
  assert.equal(await page.locator("blockquote").first().innerText(), "Show <em>text</em> literally");
  stage = "deny";
  await button("Deny", card("first")).click();
  await card("first").waitFor({ state: "detached" });
  stage = "approve for 15 minutes";
  await card("second").getByRole("combobox").selectOption("15");
  await button("Approve", card("second")).click();
  await button("Take back", card("second")).waitFor();
  assert.ok((await page.locator(".card h2").first().innerText()).endsWith(" on third"));
  stage = "take back";
  await button("Take back", card("second")).click();
  await card("second").waitFor({ state: "detached" });
  stage = "approve once";
  await button("Approve", card("third")).click();
  await button("Take back", card("third")).waitFor();
  assert.equal(errors, 0);
  stage = "shutdown and verify signed records";
  await context.close();
  server.kill("SIGINT");
  const [exit] = await deadline(exited);
  if (exit !== 0) throw new Error("Fixture validation failed");
  console.log("Phone UI passed with Chromium virtual passkeys, decisions, expiry options and signed records.");
} catch {
  // Do not include the URL, assertion, token, response or browser trace.
  console.error("Phone browser test failed during " + stage + (code ? " (" + code + ")" : ""));
  process.exitCode = 1;
} finally {
  if (browser) await browser.close();
  if (server.exitCode === null && !server.signalCode) {
    server.kill("SIGTERM");
    await deadline(exited, 3000).catch(() => server.kill("SIGKILL"));
  }
  await rm(root, { recursive: true, force: true });
}
