"use client";

import { useState, useSyncExternalStore } from "react";

type Item = { id: string; title: string };
const changed = "vaultly:guide-progress";

function subscribe(refresh: () => void) {
  window.addEventListener("storage", refresh);
  window.addEventListener(changed, refresh);
  return () => {
    window.removeEventListener("storage", refresh);
    window.removeEventListener(changed, refresh);
  };
}

function read(key: string) {
  try {
    return localStorage.getItem(key) ?? "";
  } catch {
    return null;
  }
}

export default function GuideIndex({ items }: { items: Item[] }) {
  // Two guides have the same product name and some step IDs in common.
  // Include the complete step sequence so a changed guide starts fresh.
  const key = "vaultly-guide:v1:" + items.map(item => item.id).join("/");
  const stored = useSyncExternalStore(subscribe, () => read(key), () => undefined);
  const [temporary, setTemporary] = useState<string | null>(null);
  const value = temporary ?? stored ?? "";
  const marked = items.filter(({ id }) => value.split(",").includes(id));
  const savingLocally = temporary === null && stored !== null;

  function update(ids: string[]) {
    const next = ids.join(",");
    try {
      if (next) localStorage.setItem(key, next);
      else localStorage.removeItem(key);
      setTemporary(null);
      window.dispatchEvent(new Event(changed));
    } catch {
      setTemporary(next);
    }
  }

  return (
    <div className="guide-progress">
      <p className="index-title">On this page</p>
      <ol>{items.map(({ id, title }) => {
        const checked = marked.some(item => item.id === id);
        return (
          <li key={id}>
            <input type="checkbox" checked={checked} disabled={stored === undefined}
              aria-label={`Mark ${title} complete`}
              onChange={() => {
                const ids = marked.map(item => item.id);
                update(checked ? ids.filter(item => item !== id) : [...ids, id]);
              }} />
            <a href={"#" + id}>{title}</a>
          </li>
        );
      })}</ol>
      <div className="guide-summary">
        <span role="status">{marked.length} of {items.length} complete</span>
        <button type="button" disabled={!marked.length} onClick={() => update([])}>Reset</button>
      </div>
      <progress aria-label="Guide progress" value={marked.length} max={items.length} />
      <p className="guide-storage">{stored === undefined ? "Check off steps as you go." :
        savingLocally ? "Saved in this browser." : "Progress lasts until you leave this page."}</p>
    </div>
  );
}
