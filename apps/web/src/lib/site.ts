import type { Metadata } from "next";

export const SITE_URL = "https://usevaultly.dev";
export const SITE_NAME = "Vaultly";
export const REPO_URL = "https://github.com/Growth-Club/vaultly";
export const HOME_DESCRIPTION =
  "Vaultly is the credential boundary for AI work. Agents request approved operations over MCP while keys stay encrypted on your machine. Completely free and open source (MIT), self-hostable, local-first, and write-only by design.";

/** Every content route, with the trailing slash that `trailingSlash: true` serves. */
export const ROUTES = [
  "/",
  "/agents/",
  "/docs/",
  "/self-hosted/",
  "/self-hosted/cloudflare/",
  "/security/",
  "/compare/",
  "/pricing/",
  "/changelog/",
] as const;

export type Route = (typeof ROUTES)[number];

const OG_IMAGE = { url: "/og.png", width: 1200, height: 630, alt: "Vaultly: the credential boundary for AI agents" };

/**
 * Per-page metadata. Next merges metadata shallowly, so each page sets the
 * whole openGraph and twitter objects, including the shared image.
 */
export function pageMetadata({ title, description, path }: { title?: string; description: string; path?: Route }): Metadata {
  const fullTitle = title ? `${title} | ${SITE_NAME}` : `${SITE_NAME} | The credential boundary for AI agents`;
  return {
    ...(title ? { title } : {}),
    description,
    ...(path ? { alternates: { canonical: path } } : {}),
    openGraph: {
      type: "website",
      siteName: SITE_NAME,
      locale: "en_US",
      ...(path ? { url: path } : {}),
      title: fullTitle,
      description,
      images: [OG_IMAGE],
    },
    twitter: {
      card: "summary_large_image",
      title: fullTitle,
      description,
      images: [OG_IMAGE.url],
    },
  };
}
