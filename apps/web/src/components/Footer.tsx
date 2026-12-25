import Link from "next/link";
import Logo from "./Logo";
import { TileStrip } from "./Tiles";

const columns = [
  {
    title: "Product",
    links: [
      { href: "/docs/", label: "Vaultly CLI" },
      { href: "/self-hosted/", label: "Vaultly Platform" },
      { href: "/pricing/", label: "Pricing" },
      { href: "/compare/", label: "Compare" },
      { href: "/changelog/", label: "Changelog" },
    ],
  },
  {
    title: "Developers",
    links: [
      { href: "/agents/", label: "Agent quickstart" },
      { href: "/docs/", label: "CLI quickstart" },
      { href: "https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/mcp-tools.md", label: "MCP tools" },
      { href: "https://github.com/Growth-Club/vaultly", label: "GitHub" },
    ],
  },
  {
    title: "Trust",
    links: [
      { href: "/security/", label: "Security model" },
      { href: "https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/threat-model.md", label: "Threat model" },
      { href: "/security/#verify", label: "Verify a download" },
      { href: "/.well-known/security.txt", label: "security.txt" },
    ],
  },
  {
    title: "Machine",
    links: [
      { href: "/llms.txt", label: "llms.txt" },
      { href: "/sitemap.xml", label: "Sitemap" },
      { href: "https://github.com/Growth-Club/vaultly/blob/main/AGENTS.md", label: "Agent contract" },
      { href: "https://github.com/Growth-Club/vaultly/blob/main/apps/cli/CHANGELOG.md", label: "Release notes" },
    ],
  },
];

export default function Footer() {
  return (
    <footer className="site-footer">
      <TileStrip />
      <div className="frame footer-top">
        <div className="footer-brand">
          <Link className="wordmark" href="/">
            <Logo />
            <span>Vaultly</span>
          </Link>
          <p>Vaultly lets AI agents work with your credentials without returning the values to them. Free forever and open source.</p>
        </div>
        <div className="footer-cols">
          {columns.map((column) => (
            <div key={column.title}>
              <h2>{column.title}</h2>
              <ul>
                {column.links.map((link) => (
                  <li key={link.label}>
                    {link.href.startsWith("/") ? (
                      <Link href={link.href}>{link.label}</Link>
                    ) : (
                      <a href={link.href}>{link.label}</a>
                    )}
                  </li>
                ))}
              </ul>
            </div>
          ))}
        </div>
      </div>
      <div className="frame footer-bottom">
        <span>© 2026 Vaultly</span>
        <span>Built for agents. Owned by humans.</span>
        <a href="https://usevaultly.dev">usevaultly.dev</a>
      </div>
    </footer>
  );
}
