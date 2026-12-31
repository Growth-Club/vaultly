// DOM and storage bindings for the ahead-of-time compiled Blood controls.
import * as ui from "./controls.mjs";
import { bridge } from "./bridge.mjs";

const data = bridge(() => ui);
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

const themeKey = data.call("theme_key", [], 16);
const dark = matchMedia("(prefers-color-scheme: dark)");
function applyTheme(raw, toggle = false) {
  const theme = data.call("theme_value", [raw ?? "", +toggle, +dark.matches], 16);
  const { dataset } = document.documentElement;
  if (theme) dataset.theme = theme;
  else delete dataset.theme;
  return theme;
}

watchStorage(themeKey, () => {
  try {
    applyTheme(localStorage.getItem(themeKey));
  } catch {
    // Keep the current choice when the browser blocks storage.
  }
});

document.querySelector(".theme-toggle").addEventListener("click", () => {
  const next = applyTheme(document.documentElement.dataset.theme, true);
  try {
    if (next) localStorage.setItem(themeKey, next);
    else localStorage.removeItem(themeKey);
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
  const boxes = Array.from(panel.querySelectorAll("input"));
  const key = panel.dataset.progressKey;
  const reset = panel.querySelector("button");
  const countNode = panel.querySelector("[data-count]");
  const storage = panel.querySelector(".guide-storage");
  let marked = 0;

  function render(saved) {
    boxes.forEach((box, i) => {
      box.checked = !!ui.checked(marked, i);
      box.disabled = false;
    });
    const count = ui.count(marked, boxes.length);
    countNode.textContent = String(count);
    reset.disabled = count === 0;
    panel.querySelector("progress").value = count;
    storage.textContent = saved ? storage.dataset.saved : storage.dataset.temporary;
  }

  function refresh() {
    if (!ui.can_refresh(marked)) return;
    let value;
    try {
      value = localStorage.getItem(key);
    } catch {
      render(false);
      return;
    }
    marked = data.call("guide_load", [key, value ?? ""]);
    render(true);
  }

  function save(mask, changedIndex = boxes.length) {
    const value = data.call("guide_save", [key, mask, changedIndex], key.length);
    let saved = true;
    try {
      if (value) localStorage.setItem(key, value);
      else localStorage.removeItem(key);
    } catch {
      saved = false;
    }
    marked = ui.write_result(mask, +saved);
    render(saved);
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
  let state = ui.start();
  let visible = false;
  let timer;

  function render() {
    clearTimeout(timer);
    const index = ui.example(state);
    const delay = ui.delay(state, +visible, +document.hidden);
    stage.dataset.playing = String(delay > 0);
    if (tabs[index].getAttribute("aria-pressed") !== "true") {
      tabs.forEach((tab, i) => tab.setAttribute("aria-pressed", String(i === index)));
      while (panel.lastElementChild !== bar) panel.lastElementChild.remove();
      panel.append(examples[index].cloneNode(true));
    }
    const action = document.getElementById(ui.playing(state) ? "pause-17" : "play-17");
    play.setAttribute("aria-label", action.dataset.label);
    play.replaceChildren(action.content.cloneNode(true));
    panel.querySelectorAll("li").forEach((item, i) => item.classList.toggle("shown", !!ui.revealed(state, i)));
    const permission = panel.querySelector(".switch");
    const allowed = !!ui.permission(state, Number(tabs[index].dataset.granted));
    permission.classList.toggle("switch-on", allowed);
    permission.classList.toggle("switch-off", !allowed);
    permission.querySelector("circle").setAttribute("cx", allowed ? "32" : "14");
    panel.querySelector(".demo-result").classList.toggle("shown", !!ui.finished(state));
    if (delay) timer = setTimeout(() => {
      state = ui.tick(state, +still.matches);
      render();
    }, delay);
  }

  tabs.forEach((tab, i) => tab.addEventListener("click", () => {
    state = ui.select_example(i);
    render();
  }));
  play.addEventListener("click", () => {
    state = ui.play_pause(state);
    render();
  });
  still.addEventListener("change", () => {
    const next = ui.motion(state, +still.matches);
    if (state !== next) {
      state = next;
      render();
    }
  });
  document.addEventListener("visibilitychange", render);
  new IntersectionObserver(([entry]) => {
    visible = entry.isIntersecting;
    render();
  }).observe(stage);
}

document.querySelectorAll(".guide-progress").forEach(guide);
document.querySelectorAll(".hero-stage").forEach(demo);
