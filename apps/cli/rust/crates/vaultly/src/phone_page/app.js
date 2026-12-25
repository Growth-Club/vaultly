"use strict";

// Text from Vaultly is only ever set as text, never as HTML.
const main = document.getElementById("main");
const message = document.getElementById("message");
let token = null;
let credentialId = null;
let shown = "";
let timer = 0;
let busy = false;

function el(tag, attributes, ...children) {
  const node = document.createElement(tag);
  for (const [name, value] of Object.entries(attributes || {})) {
    if (name === "onclick") node.addEventListener("click", value);
    else node.setAttribute(name, value);
  }
  node.append(...children.filter((child) => child != null));
  return node;
}

let fading = 0;
function say(text, bad) {
  clearTimeout(fading);
  if (text && !bad) fading = setTimeout(say, 4000);
  message.className = bad ? "bad" : "";
  message.textContent = text || "";
}

const toBytes = (text) =>
  Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));
const toText = (buffer) =>
  btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");

async function call(path, body) {
  let response;
  try {
    response = await fetch("/api/" + path, {
      method: "POST",
      headers: { "content-type": "application/json", ...(token && { authorization: "Bearer " + token }) },
      body: JSON.stringify(body || {}),
    });
  } catch {
    throw new Error("Your computer does not answer. Is `vaultly phone serve` still running?");
  }
  const answer = await response.json().catch(() => ({}));
  if (response.status === 401 && token) {
    lock();
  }
  if (!response.ok) throw new Error(answer.error || "Something went wrong.");
  return answer;
}

// One action at a time, with its error shown at the bottom.
function action(work) {
  return async () => {
    if (busy) return;
    busy = true;
    say("");
    document.querySelectorAll("button").forEach((b) => (b.disabled = true));
    try {
      await work();
    } catch (error) {
      say(error.name === "NotAllowedError" ? "Not confirmed. Nothing was changed." : error.message, true);
    } finally {
      busy = false;
      document.querySelectorAll("button").forEach((b) => (b.disabled = false));
    }
  };
}

async function sign(challenge) {
  const { response, rawId } = await navigator.credentials.get({
    publicKey: {
      challenge: toBytes(challenge),
      userVerification: "required",
      allowCredentials: credentialId ? [{ type: "public-key", id: toBytes(credentialId) }] : [],
    },
  });
  return {
    credentialId: toText(rawId),
    clientData: toText(response.clientDataJSON),
    authenticatorData: toText(response.authenticatorData),
    signature: toText(response.signature),
  };
}

function lock() {
  token = null;
  shown = "";
  clearInterval(timer);
  main.replaceChildren(
    el("h2", {}, "Approve requests"),
    el("p", { class: "muted" }, "Unlock with the passkey of this phone to see what your agents ask for."),
    el("button", { onclick: action(unlock) }, "Unlock"),
  );
}

async function unlock() {
  const { challenge } = await call("start");
  const assertion = await sign(challenge);
  const answer = await call("open", { assertion });
  token = answer.token;
  credentialId = assertion.credentialId;
  await refresh();
  timer = setInterval(() => {
    if (!busy && !document.hidden) refresh().catch((error) => say(error.message, true));
  }, 5000);
}

async function refresh() {
  const { requests } = await call("requests");
  const next = JSON.stringify(requests);
  if (next === shown) return;
  shown = next;
  const cards = requests.map(card);
  main.replaceChildren(
    ...(cards.length ? cards : [
      el("h2", {}, "Nothing to decide"),
      el("p", { class: "muted" }, "New requests appear here while this page is open."),
    ]),
  );
}

const time = (text) => new Date(text).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

function card({ request, seen }) {
  const rows = [
    ["Agent", request.agent],
    ["Vault", request.vault],
    ["Target", request.target],
    ...Object.entries(request.details),
    ["Asked", time(request.requestedAt)],
  ].filter(([, value]) => value);
  const facts = el("dl", {}, ...rows.flatMap(([name, value]) => [el("dt", {}, name), el("dd", {}, value)]));
  const what = request.agent + " wants " + request.operation + " on "
    + (request.target || request.details.destination || request.vault);
  const head = [
    el("h2", {}, what),
    el("h3", {}, "What it does"),
    el("ul", {}, ...request.sideEffects.map((effect) => el("li", {}, effect))),
    request.reason && el("h3", {}, "The agent's reason (not checked)"),
    request.reason && el("blockquote", {}, request.reason),
    facts,
  ];
  if (request.status === "approved") {
    return el("section", { class: "card" }, ...head,
      el("p", { class: "until" }, el("strong", {}, "Approved until " + time(request.expiresAt))),
      el("button", { class: "second", onclick: action(async () => {
        await call("revoke", { id: request.id });
        await refresh();
        say("Taken back.");
      }) }, "Take back"));
  }
  const choice = el("select", { id: "for-" + request.id },
    el("option", { value: "" }, "Once, within 60 minutes"),
    el("option", { value: "15" }, "Any number of times for 15 minutes"),
    el("option", { value: "60" }, "Any number of times for 60 minutes"));
  return el("section", { class: "card" }, ...head,
    el("label", { for: choice.id }, "Allow this"),
    choice,
    el("button", { onclick: action(async () => {
      const minutes = choice.value ? Number(choice.value) : null;
      const { challenge } = await call("prepare", { id: request.id, seen, minutes });
      await call("approve", { id: request.id, assertion: await sign(challenge) });
      await refresh();
      say("Approved.");
    }) }, "Approve"),
    el("button", { class: "second", onclick: action(async () => {
      await call("deny", { id: request.id });
      await refresh();
      say("Denied.");
    }) }, "Deny"));
}

function pairing(link) {
  const name = el("input", { id: "name", maxlength: "40", autocomplete: "off", value: "My phone" });
  main.replaceChildren(
    el("h2", {}, "Pair this phone"),
    el("p", {}, "It makes a passkey, unlocked with your fingerprint, your face or the phone's code. With it you can approve what your agents ask for."),
    el("label", { for: "name" }, "Name of this phone"),
    name,
    el("button", { onclick: action(async () => {
      const { challenge, user } = await call("pair", { link });
      const { response, rawId } = await navigator.credentials.create({
        publicKey: {
          challenge: toBytes(challenge),
          rp: { name: "Vaultly" },
          user: { id: toBytes(user), name: "Vaultly approvals", displayName: "Vaultly approvals" },
          pubKeyCredParams: [{ type: "public-key", alg: -7 }],
          authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
          attestation: "none",
        },
      });
      const paired = await call("paired", {
        link,
        name: name.value,
        passkey: {
          credentialId: toText(rawId),
          clientData: toText(response.clientDataJSON),
          authenticatorData: toText(response.getAuthenticatorData()),
          publicKey: toText(response.getPublicKey()),
        },
      });
      main.replaceChildren(
        el("h2", {}, "Paired"),
        el("p", {}, paired.name + " can approve requests now. On your computer, run vaultly phone serve, then open this page again without the pairing link."),
        el("p", { class: "muted" }, "Tip: add " + location.origin + " to your home screen."));
    }) }, "Make a passkey"));
}

const link = /^#pair=([\w-]+)$/.exec(location.hash);
if (!window.PublicKeyCredential) {
  main.replaceChildren(el("h2", {}, "This browser has no passkeys"),
    el("p", {}, "Open this page over https:// in an up-to-date browser."));
} else if (link) {
  history.replaceState(null, "", "/");
  pairing(link[1]);
} else {
  lock();
}
