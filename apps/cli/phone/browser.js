// Browser adapters for the screens and actions from phone_ui.
// The app never interprets agent-supplied text as markup.
((ui) => {
  "use strict";
  const main = document.getElementById("main");
  const message = document.getElementById("message");
  const { messages, passkeys, screens } = ui;
  let current, token, credentialId, link, shown, timer, fading, polling, busy = false;
  const bytes = (text) => Uint8Array.from(atob(text.replace(/-/g, "+").replace(/_/g, "/")), c => c.charCodeAt(0));
  const encoded = (buffer) => btoa(String.fromCharCode(...new Uint8Array(buffer)))
    .replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  const when = (text) => new Date(text).toLocaleString([], { dateStyle: "medium", timeStyle: "short" });

  function render(view, item = {}) {
    const nodes = [document.createDocumentFragment()];
    const inputs = new Map();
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
      if (el.field) inputs.set(el.field, node);
      if (el.repeated) {
        const choice = inputs.get("minutes");
        choice.setAttribute("aria-describedby", node.id);
        node.setAttribute("aria-live", "polite");
        choice.addEventListener("change", () => {
          node.textContent = choice.value ? el.repeated : el.text;
        });
      }
      if (el.action) node.addEventListener("click", () => {
        if (node.isConnected) run(el.action, item, inputs);
      });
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

  function show(screen, views = []) {
    current = screen;
    shown = undefined;
    if (!screen.keepLink) link = undefined;
    if (!screen.poll) {
      clearInterval(timer);
      timer = token = credentialId = undefined;
    } else {
      timer ??= setInterval(poll, ui.pollMs);
    }
    main.replaceChildren(...(views.length ? views : [render(screen.view)]));
  }

  async function call(path, body = {}, signal) {
    let reply;
    try {
      reply = await fetch("/api/" + path, {
        method: "POST",
        signal,
        headers: {
          "content-type": "application/json", accept: ui.mediaType,
          ...(token && { authorization: "Bearer " + token }),
        },
        body: JSON.stringify(body),
      });
    } catch {
      throw new Error(messages.offline);
    }
    const data = await reply.json().catch(() => ({}));
    signal?.throwIfAborted();
    if (reply.status === 401 && token) show(screens.locked);
    if (!reply.ok) throw new Error(data.error || messages.failed);
    return data;
  }

  async function refresh(signal) {
    const { cards } = await call(ui.feed, {}, signal);
    if (!Array.isArray(cards)) throw new Error(messages.failed);
    const next = JSON.stringify(cards);
    if (signal?.aborted || next === shown) return;
    const views = cards.map((item) => render(item.view, item));
    if (current === screens.retry) say();
    show(screens.inbox, views);
    shown = next;
  }

  async function poll() {
    if (busy || polling || !current.poll || !token || document.hidden) return;
    polling = new AbortController();
    try {
      await refresh(polling.signal);
    } catch (error) {
      if (!polling.signal.aborted) say(error.message, true);
    } finally {
      polling = undefined;
    }
  }

  async function passkey({ challenge, user }) {
    const { response, rawId } = await navigator.credentials.create({ publicKey: {
      ...passkeys.create,
      challenge: bytes(challenge),
      user: { ...passkeys.create.user, id: bytes(user) },
    } });
    return { credentialId: encoded(rawId), clientData: encoded(response.clientDataJSON),
      authenticatorData: encoded(response.getAuthenticatorData()), publicKey: encoded(response.getPublicKey()) };
  }

  async function sign({ challenge }) {
    const { response, rawId } = await navigator.credentials.get({ publicKey: {
      challenge: bytes(challenge), userVerification: passkeys.userVerification,
      allowCredentials: credentialId ? [{ type: passkeys.credentialType, id: bytes(credentialId) }] : [],
    } });
    return { credentialId: encoded(rawId), clientData: encoded(response.clientDataJSON),
      authenticatorData: encoded(response.authenticatorData), signature: encoded(response.signature) };
  }

  async function run(action, { id, seen }, inputs) {
    if (busy || !current.actions.includes(action)) return;
    const plan = ui.actions[action];
    busy = true;
    // A delayed background response must never replace a newer decision.
    polling?.abort();
    say();
    document.querySelectorAll("button").forEach(b => b.disabled = true);
    try {
      const values = { id, seen, link };
      for (const [name, node] of inputs) {
        values[name] = node.localName === "select" ? Number(node.value) || null : node.value;
      }
      for (const step of plan.steps) {
        const body = Object.fromEntries(step.fields.map(name => [name, values[name]]));
        const answer = await call(step.endpoint, body);
        switch (step.effect) {
          case "": break;
          case "create": values.passkey = await passkey(answer); break;
          case "finish": show(screens.paired, [render(answer)]); break;
          case "sign": values.assertion = await sign(answer); break;
          case "session":
            if (!answer.token) throw new Error(messages.failed);
            token = answer.token;
            credentialId = values.assertion.credentialId;
            break;
          default: throw new Error(messages.reload);
        }
      }
      if (plan.refresh) {
        try {
          await refresh();
        } catch (error) {
          if (token) show(screens.retry);
          throw error;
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

  const pairing = location.hash.startsWith(ui.pairMarker);
  if (pairing) {
    const value = location.hash.slice(ui.pairMarker.length);
    history.replaceState(null, "", "/");
    if (value.length === ui.pairChars && /^[\w-]+$/.test(value) && encoded(bytes(value)) === value) link = value;
  }
  if (!window.PublicKeyCredential) show(screens.unsupported);
  else if (pairing) show(link ? screens.pair : screens.invalid);
  else show(screens.locked);
})(vaultlyPhone);
