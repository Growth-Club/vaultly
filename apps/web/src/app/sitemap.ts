import type { MetadataRoute } from "next";
import { ROUTES, SITE_URL } from "@/lib/site";

// `output: "export"` only prerenders metadata routes that are explicitly static.
export const dynamic = "force-static";

export default function sitemap(): MetadataRoute.Sitemap {
  return ROUTES.map((route) => ({ url: `${SITE_URL}${route}` }));
}
