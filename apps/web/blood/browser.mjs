// DOM adapters for the state transitions compiled from controls/state.blood.
import * as ui from "./controls.mjs";

const fragment = (id) => document.getElementById(id).content.cloneNode(true);

// A page restored from the back/forward cache may have missed changes
// made in another tab. A null storage key means the origin was cleared.
function watchStorage(key, refresh) {
  window.addEventListener("storage", (event) => {
    if (event.key === key || event.key === null) refresh();
  });
  window.addEventListener("pageshow", (event) => {
    if (event.persisted) refresh();
  });
}

function applyTheme(theme) {
  const { dataset } = document.documentElement;
  if (theme === "light" || theme === "dark") dataset.theme = theme;
  else delete dataset.theme;
}

watchStorage("theme", () => {
  try {
    applyTheme(localStorage.getItem("theme"));
  } catch {
    // Keep the current choice when the browser blocks storage.
  }
});

document.querySelector(".theme-toggle").addEventListener("click", () => {
  const root = document.documentElement;
  const themes = [undefined, "light", "dark"];
  const next = themes[ui.theme(themes.indexOf(root.dataset.theme), +matchMedia("(prefers-color-scheme: dark)").matches)];
  applyTheme(next);
  try {
    if (next) localStorage.setItem("theme", next);
    else localStorage.removeItem("theme");
  } catch {
    // The page still honours an in-memory choice when storage is disabled.
  }
});

for (const block of document.querySelectorAll(".command")) {
  const button = block.querySelector("button");
  const code = block.querySelector("code");
  button.addEventListener("click", async () => {
    try {
      await navigator.clipboard.writeText(code.textContent);
      button.replaceChildren(fragment("copy-success"));
    } catch {
      const range = document.createRange();
      range.selectNodeContents(code);
      const selection = window.getSelection();
      selection?.removeAllRanges();
      selection?.addRange(range);
      button.replaceChildren(fragment("copy-manual"));
    }
  });
}

function guide(panel) {
  const ids = Array.from(panel.querySelectorAll("ol a"), (a) => a.hash.slice(1));
  const boxes = Array.from(panel.querySelectorAll("input"));
  const key = panel.dataset.progressKey;
  const reset = panel.querySelector("button");
  const countNode = panel.querySelector("[data-count]");
  const storage = panel.querySelector(".guide-storage");
  let unsaved = false;
  let marked = 0;

  function render(saved) {
    boxes.forEach((box, i) => {
      box.checked = !!ui.checked(marked, i);
      box.disabled = false;
    });
    const count = ui.count(marked, ids.length);
    countNode.textContent = String(count);
    reset.disabled = count === 0;
    panel.querySelector("progress").value = count;
    storage.textContent = saved ? storage.dataset.saved : storage.dataset.temporary;
  }

  function refresh() {
    // Preserve local edits after a failed write. A failed read alone should
    // allow the next notification to bring the page back in sync.
    if (unsaved) return;
    let value;
    try {
      value = localStorage.getItem(key);
    } catch {
      render(false);
      return;
    }
    const saved = (value ?? "").split(",");
    marked = 0;
    ids.forEach((id, i) => {
      if (saved.includes(id)) marked = ui.toggle(marked, i);
    });
    render(true);
  }

  function save(mask, changedIndex = ids.length) {
    const selected = [];
    ids.forEach((id, i) => {
      const slot = ui.position(mask, i, changedIndex);
      if (slot >= 0) selected[slot] = id;
    });
    const value = selected.join(",");
    try {
      if (value) localStorage.setItem(key, value);
      else localStorage.removeItem(key);
      unsaved = false;
    } catch {
      unsaved = true;
    }
    marked = mask;
    render(!unsaved);
  }
  boxes.forEach((box, i) => box.addEventListener("change", () => save(ui.toggle(marked, i), i)));
  reset.addEventListener("click", () => save(0));
  watchStorage(key, refresh);
  refresh();
}

function demo(stage) {
  const panel = stage.querySelector(".demo");
  const bar = panel.querySelector(".demo-bar");
  const tabs = Array.from(bar.querySelectorAll("[aria-pressed]"));
  const play = bar.querySelector(".demo-play");
  const still = matchMedia("(prefers-reduced-motion: reduce)");
  const examples = tabs.map((_, i) => {
    if (i) return fragment("demo-" + i);
    const first = document.createDocumentFragment();
    for (const child of Array.from(panel.children).slice(1)) first.append(child.cloneNode(true));
    return first;
  });
  let frame = ui.choose(0);
  let visible = false;
  let playing = true;
  let manual = false;
  let timer;

  function render() {
    clearTimeout(timer);
    const index = ui.example(frame);
    const delay = ui.delay(frame, +playing, +(visible && !document.hidden));
    stage.dataset.playing = String(delay > 0);
    if (tabs[index].getAttribute("aria-pressed") !== "true") {
      tabs.forEach((tab, i) => tab.setAttribute("aria-pressed", String(i === index)));
      while (panel.lastElementChild !== bar) panel.lastElementChild.remove();
      panel.append(examples[index].cloneNode(true));
    }
    const action = document.getElementById(playing ? "pause-17" : "play-17");
    play.setAttribute("aria-label", action.dataset.label);
    play.replaceChildren(action.content.cloneNode(true));
    panel.querySelectorAll("li").forEach((item, i) => item.classList.toggle("shown", !!ui.revealed(frame, i)));
    const permission = panel.querySelector(".switch");
    const allowed = !!ui.permission(frame, Number(tabs[index].dataset.granted));
    permission.classList.toggle("switch-on", allowed);
    permission.classList.toggle("switch-off", !allowed);
    permission.querySelector("circle").setAttribute("cx", allowed ? "32" : "14");
    panel.querySelector(".demo-result").classList.toggle("shown", !!ui.finished(frame));
    if (delay) timer = setTimeout(() => {
      const next = ui.advance(frame, +(still.matches && !manual));
      if (next === frame) playing = false;
      frame = next;
      render();
    }, delay);
  }

  tabs.forEach((tab, i) => tab.addEventListener("click", () => {
    frame = ui.choose(i);
    playing = false;
    render();
  }));
  play.addEventListener("click", () => {
    playing = !playing;
    manual = playing;
    render();
  });
  still.addEventListener("change", () => {
    if (!still.matches) return;
    playing = false;
    frame = ui.choose(ui.example(frame));
    render();
  });
  document.addEventListener("visibilitychange", render);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    render();
  }).observe(stage);
}

document.querySelectorAll(".guide-progress").forEach(guide);
document.querySelectorAll(".hero-stage").forEach(demo);
