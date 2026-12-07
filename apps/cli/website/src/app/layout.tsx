import type { Metadata } from "next";
import "./globals.css";
import "./launch.css";

export const metadata: Metadata = {
  title: { default: "Vaultly | Credentials for AI agents", template: "%s | Vaultly" },
  description: "Use Vaultly CLI to give coding agents approved access to credentials. Run Vaultly Platform on your own infrastructure for service status and team audit events.",
  icons: { icon: "/logo.svg" },
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="en">
      <body>{children}</body>
    </html>
  );
}
