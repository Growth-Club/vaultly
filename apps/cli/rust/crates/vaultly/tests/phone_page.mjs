// Drives the approval page in a real browser with a virtual passkey. Started
// by `the_page_works_in_a_real_browser` in access.rs, which reads the lines
// this prints and answers on stdin.
//
//   node phone_page.mjs <browser> <profile directory> <pairing link>
//
// Set VAULTLY_TEST_SCREENSHOTS to a directory to keep pictures of the page.
import { spawn } from "node:child_process";
import { writeFileSync } from "node:fs";
import { createInterface } from "node:readline";

const [browser, profile, link] = process.argv.slice(2);
const page = new URL(link).origin + "/";
const pictures = process.env.VAULTLY_TEST_SCREENSHOTS;
const input = createInterface({ input: process.stdin })[Symbol.asyncIterator]();
setTimeout(() => fail(new Error("no result within 50 seconds")), 50_000).unref();

const chrome = spawn(browser, [
  "--headless=new", "--no-sandbox", "--disable-gpu", "--no-first-run",
  "--remote-debugging-port=0", `--user-data-dir=${profile}`, "about:blank",
], { stdio: ["ignore", "ignore", "pipe"] });

function fail(error) {
  console.error(error);
  chrome.kill();
  process.exit(1);
}
process.on("unhandledRejection", fail);

const endpoint = await new Promise((resolve, reject) => {
  chrome.on("error", reject);
  createInterface({ input: chrome.stderr }).on("line", (line) => {
    const found = /DevTools listening on (ws:\S+)/.exec(line);
    if (found) resolve(found[1]);
  });
});
const socket = new WebSocket(endpoint);
await new Promise((resolve) => socket.addEventListener("open", resolve));
const waiting = new Map();
const problems = [];
let calls = 0;
let session;
socket.addEventListener("message", ({ data }) => {
  const { id, method, params, result, error } = JSON.parse(data);
  if (id) error ? waiting.get(id).reject(new Error(error.message)) : waiting.get(id).resolve(result);
  if (method === "Runtime.exceptionThrown") problems.push(params.exceptionDetails.text);
  if (method === "Log.entryAdded" && params.entry.source === "security") problems.push(params.entry.text);
});
const send = (method, params = {}) =>
  new Promise((resolve, reject) => {
    waiting.set(++calls, { resolve, reject });
    socket.send(JSON.stringify({ id: calls, method, params, sessionId: session }));
  });

const { targetInfos } = await send("Target.getTargets");
const { targetId } = targetInfos.find((target) => target.type === "page");
({ sessionId: session } = await send("Target.attachToTarget", { targetId, flatten: true }));
for (const domain of ["Page", "Runtime", "Log", "WebAuthn"]) await send(domain + ".enable");
await send("WebAuthn.addVirtualAuthenticator", {
  options: {
    protocol: "ctap2", transport: "internal", hasResidentKey: true,
    hasUserVerification: true, isUserVerified: true,
  },
});
await send("Emulation.setDeviceMetricsOverride", { width: 390, height: 844, deviceScaleFactor: 2, mobile: true });

async function evaluate(expression) {
  const { result, exceptionDetails } = await send("Runtime.evaluate", { expression, returnByValue: true });
  if (exceptionDetails) throw new Error(exceptionDetails.text);
  return result.value;
}

async function until(text) {
  for (let i = 0; i < 100; i++) {
    const body = await evaluate("document.body?.innerText ?? ''");
    if (body.includes(text)) return body;
    await new Promise((resolve) => setTimeout(resolve, 100));
  }
  throw new Error(`"${text}" did not appear:\n${await evaluate("document.body.innerText")}`);
}

const click = (label) => evaluate(`[...document.querySelectorAll("button")].find((b) => b.textContent === ${JSON.stringify(label)}).click()`);

async function picture(name) {
  if (!pictures) return;
  for (const scheme of ["light", "dark"]) {
    await send("Emulation.setEmulatedMedia", { features: [{ name: "prefers-color-scheme", value: scheme }] });
    const { data } = await send("Page.captureScreenshot", { captureBeyondViewport: true });
    writeFileSync(`${pictures}/${name}-${scheme}.png`, Buffer.from(data, "base64"));
  }
}

async function next(done) {
  if (problems.length) throw new Error(problems.join("\n"));
  console.log(done);
  return (await input.next()).value;
}

await send("Page.navigate", { url: link });
await until("Pair this phone");
await picture("pair");
await click("Make a passkey");
await until("can approve requests now");
await next("paired");

await send("Page.navigate", { url: page });
await until("Unlock with the passkey");
await picture("locked");
await click("Unlock");
const request = await until("wants deploy");
for (const part of ["release 2.4", "What it does", "acme-web-staging"]) {
  if (!request.includes(part)) throw new Error(`"${part}" is missing:\n${request}`);
}
await picture("request");
await click("Approve");
await until("Approved until");
await picture("approved");
await next("approved");

await until("Nothing to decide");
await next("used");
await until("wants deploy");
await click("Deny");
await until("Denied.");
await picture("empty");
await next("denied");
chrome.kill();
process.exit(0);
