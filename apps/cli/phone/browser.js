// Browser adapters for the screens and actions from phone_ui.
// The app never interprets agent-supplied text as markup.
((ui) => {
  "use strict";
  const main = document.getElementById("main");
  const message = document.getElementById("message");
  const { messages } = ui;
  let token, credentialId, link, shown, timer, fading, busy = false;
  const bytes = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const encoded = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const when = (text) => new Date(text).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

  function render(view, item = {}) {
    const nodes = [document.createDocumentFragment()];
    for (const el of view) {
      const node = document.createElement(el.tag);
      node.textContent = el.text + (el.date ? when(el.date) : "");
      if (el.style) node.className = el.style;
      if (el.id) node.id = el.id;
      if (el.labelFor) node.htmlFor = el.labelFor;
      if (el.tag === "input") {
        node.maxLength = ui.maxName;
        node.autocomplete = "off";
        node.defaultValue = el.value;
      }
      if (el.tag === "option") node.value = el.value;
      if (el.action) node.addEventListener("click", () => run(el.action, item));
      nodes[el.parent].append(node);
      nodes.push(node);
    }
    return nodes[0];
  }

  function say(text = "", bad = false) {
    clearTimeout(fading);
    if (text && !bad) fading = setTimeout(say, ui.dismissMs);
    message.className = bad ? "bad" : "";
    message.textContent = text;
  }

  function lock() {
    token = credentialId = shown = undefined;
    clearInterval(timer);
    main.replaceChildren(render(ui.screens.locked));
  }

  async function call(path, body = {}) {
    let reply;
    try {
      reply = await fetch("/api/" + path, {
        method: "POST",
        headers: {
          "content-type": "application/json", accept: "application/vnd.vaultly.phone+json",
          ...(token && { authorization: "Bearer " + token }),
        },
        body: JSON.stringify(body),
      });
    } catch {
      throw new Error(messages.offline);
    }
    const data = await reply.json().catch(() => ({}));
    if (reply.status === 401 && token) lock();
    if (!reply.ok) throw new Error(data.error || messages.failed);
    return data;
  }

  async function refresh() {
    const current = token;
    const { cards } = await call("requests");
    const next = JSON.stringify(cards);
    if (current !== token || next === shown) return;
    const views = cards.map((item) => render(item.view, item));
    main.replaceChildren(...(views.length ? views : [render(ui.screens.empty)]));
    shown = next;
  }

  async function passkey({ challenge, user }) {
    const { response, rawId } = await navigator.credentials.create({ publicKey: {
      challenge: bytes(challenge),
      rp: { name: messages.serviceName },
      user: { id: bytes(user), name: messages.accountName, displayName: messages.accountName },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      attestation: "none",
    } });
    return { credentialId: encoded(rawId), clientData: encoded(response.clientDataJSON),
      authenticatorData: encoded(response.getAuthenticatorData()), publicKey: encoded(response.getPublicKey()) };
  }

  async function sign({ challenge }) {
    const { response, rawId } = await navigator.credentials.get({ publicKey: {
      challenge: bytes(challenge), userVerification: "required",
      allowCredentials: credentialId ? [{ type: "public-key", id: bytes(credentialId) }] : [],
    } });
    return { credentialId: encoded(rawId), clientData: encoded(response.clientDataJSON),
      authenticatorData: encoded(response.authenticatorData), signature: encoded(response.signature) };
  }

  async function run(action, { id, seen }) {
    if (busy) return;
    const plan = ui.actions[action];
    busy = true;
    say();
    document.querySelectorAll("button").forEach(b => b.disabled = true);
    try {
      let answer, assertion, created;
      for (const step of plan.steps) {
        switch (step) {
          case "start": answer = await call(step); break;
          case "pair": answer = await call(step, { link }); break;
          case "create": created = await passkey(answer); break;
          case "paired":
            answer = await call(step, { link, name: document.getElementById("name").value, passkey: created });
            link = undefined;
            break;
          case "finish": main.replaceChildren(render(answer)); break;
          case "sign": assertion = await sign(answer); break;
          case "open":
            token = (await call(step, { assertion })).token;
            credentialId = assertion.credentialId;
            break;
          case "requests": await refresh(); break;
          case "prepare": {
            const minutes = Number(document.getElementById("for-" + id).value) || null;
            answer = await call(step, { id, seen, minutes });
            break;
          }
          case "approve": await call(step, { id, assertion }); break;
          case "deny": case "revoke": await call(step, { id }); break;
          case "poll":
            clearInterval(timer);
            timer = setInterval(() => {
              if (!busy && token && !document.hidden) refresh().catch(error => say(error.message, true));
            }, ui.pollMs);
            break;
          default: throw new Error(messages.reload);
        }
      }
      say(plan.message);
    } catch (error) {
      say(error.name === "NotAllowedError" ? messages.cancelled : error.message, true);
    } finally {
      busy = false;
      document.querySelectorAll("button").forEach(b => b.disabled = false);
    }
  }

  if (!window.PublicKeyCredential) main.replaceChildren(render(ui.screens.unsupported));
  else if (/^#pair=[\w-]+$/.test(location.hash)) {
    link = location.hash.slice(6);
    history.replaceState(null, "", "/");
    main.replaceChildren(render(ui.screens.pair));
  } else lock();
})(vaultlyPhone);
