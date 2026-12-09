import type { Metadata } from "next";
import Nav from "@/components/Nav";
import Footer from "@/components/Footer";
import { HOME_DESCRIPTION, SITE_URL, pageMetadata } from "@/lib/site";
import "./globals.css";
import "./launch.css";

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: { default: "Vaultly | Credentials for AI agents", template: "%s | Vaultly" },
  icons: { icon: "/logo.svg" },
  // No canonical here: each page sets its own, and the 404 page must not claim "/".
  ...pageMetadata({ description: HOME_DESCRIPTION }),
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body className="launch">
        <a className="skip-link" href="#main">Skip to content</a>
        <Nav />
        <main id="main" tabIndex={-1}>{children}</main>
        <Footer />
      </body>
    </html>
  );
}
