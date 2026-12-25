import type { Metadata } from "next";
import localFont from "next/font/local";
import Nav from "@/components/Nav";
import Footer from "@/components/Footer";
import { HOME_DESCRIPTION, REPO_URL, SITE_URL, pageMetadata } from "@/lib/site";
import { THEME_SCRIPT } from "@/lib/theme";
import "./globals.css";
import "./launch.css";

// Served from this origin: the CSP allows no other font source.
const albertSans = localFont({
  src: "../../node_modules/@fontsource-variable/albert-sans/files/albert-sans-latin-wght-normal.woff2",
  weight: "100 900",
  variable: "--font-albert",
});

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: { default: "Vaultly | The credential boundary for AI agents", template: "%s | Vaultly" },
  applicationName: "Vaultly",
  category: "developer tools",
  icons: { icon: "/logo.svg" },
  // No canonical here: each page sets its own, and the 404 page must not claim "/".
  ...pageMetadata({ description: HOME_DESCRIPTION }),
};

const softwareSchema = {
  "@context": "https://schema.org",
  "@type": "SoftwareApplication",
  name: "Vaultly",
  applicationCategory: "DeveloperApplication",
  operatingSystem: "macOS, Linux",
  description: HOME_DESCRIPTION,
  url: SITE_URL,
  sameAs: [REPO_URL],
  offers: { "@type": "Offer", price: "0", priceCurrency: "USD" },
  featureList: [
    "MCP server with 38 agent tools",
    "AES-256-GCM local vaults",
    "Policy-scoped operations",
    "Cloudflare Pages and Workers deployment",
    "Hash-chained audit log",
  ],
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en" className={albertSans.variable} suppressHydrationWarning>
      <head>
        <script dangerouslySetInnerHTML={{ __html: THEME_SCRIPT }} />
      </head>
      <body>
        <a className="skip-link" href="#main">Skip to content</a>
        <Nav />
        <main id="main" tabIndex={-1}>{children}</main>
        <Footer />
        <script
          type="application/ld+json"
          dangerouslySetInnerHTML={{ __html: JSON.stringify(softwareSchema) }}
        />
      </body>
    </html>
  );
}
