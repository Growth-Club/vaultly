"use client";

import { useLayoutEffect } from "react";
import { Moon, Sun } from "lucide-react";
import { THEME_KEY, savedTheme } from "@/lib/theme";

/**
 * Switches the theme. Without a saved choice the page follows the system
 * setting, and choosing the system's own theme forgets the saved choice.
 */
export default function ThemeToggle() {
  // React resets <html> on its development remount; the script in the layout
  // has already done this in production.
  useLayoutEffect(() => {
    const theme = savedTheme();
    if (theme) document.documentElement.dataset.theme = theme;
  }, []);

  function toggle() {
    const root = document.documentElement;
    const system = window.matchMedia("(prefers-color-scheme: dark)").matches ? "dark" : "light";
    const next = (root.dataset.theme ?? system) === "dark" ? "light" : "dark";
    if (next === system) delete root.dataset.theme;
    else root.dataset.theme = next;
    try {
      if (next === system) localStorage.removeItem(THEME_KEY);
      else localStorage.setItem(THEME_KEY, next);
    } catch {
      // Storage is blocked: the choice lasts until the page is loaded again.
    }
  }

  return (
    <button type="button" className="theme-toggle" onClick={toggle} aria-label="Switch between light and dark theme">
      <Moon className="for-light" size={19} aria-hidden="true" />
      <Sun className="for-dark" size={19} aria-hidden="true" />
    </button>
  );
}
