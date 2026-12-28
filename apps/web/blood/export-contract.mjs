// Shared by the website export checks and browser tests.
export const SITE_URL = "https://usevaultly.dev";

/** Every content route, with the trailing slash that Cloudflare Pages serves. */
export const ROUTES = /** @type {const} */ ([
  "/",
  "/agents/",
  "/docs/",
  "/self-hosted/",
  "/self-hosted/cloudflare/",
  "/security/",
  "/compare/",
  "/pricing/",
  "/changelog/",
]);

export const THEME_KEY = "theme";

/** Runs in <head> before the first paint, so a saved theme never flashes. */
export const THEME_SCRIPT = `try{var t=localStorage.getItem("${THEME_KEY}");if(t==="light"||t==="dark")document.documentElement.dataset.theme=t}catch(e){}`;
