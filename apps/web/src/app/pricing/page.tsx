import Link from "next/link";
import { Tag } from "lucide-react";
import PageHead from "@/components/PageHead";
import { REPO_URL, pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({
  title: "Pricing",
  description: "Vaultly CLI and Vaultly Platform are free, MIT-licensed and run on your own machines. There are no paid tiers.",
  path: "/pricing/",
});

const tiers = [
  {
    name: "Vaultly CLI", price: "Free", desc: "MIT licensed. Runs on your machine with unlimited vaults and secrets.",
    items: ["AES-256-GCM local vaults", "CLI and MCP server", "Policy-scoped agent operations", "Cloudflare deployment targets", "Hash-chained audit log", "Secret versioning and trash"],
    cta: { href: "/docs/", label: "Install the CLI" },
  },
  {
    name: "Vaultly Platform", price: "Free", desc: "MIT licensed. Self-host it with Docker Compose or on Cloudflare Workers.",
    items: ["Shared event log", "List of vault names (on Cloudflare)", "Viewer and admin tokens", "No endpoint for a credential"],
    cta: { href: "/self-hosted/", label: "Set up Platform" },
  },
  {
    name: "Ideas", price: "Not built", desc: "Requests under consideration. None of this exists today, and what ships in Vaultly stays free.",
    items: ["Shared team vaults", "Change approvals", "Longer audit retention", "SSO, SCIM and SAML", "Managed hosting"],
    cta: { href: `${REPO_URL}/issues`, label: "Discuss on GitHub" },
    roadmap: true,
  },
];

export default function Pricing() {
  return (
    <>
      <PageHead eyebrow={<><Tag size={17} aria-hidden="true" />Pricing</>} title="Completely free, forever." intro="Vaultly costs nothing and always will: MIT-licensed end to end, with no paid tiers and nothing to buy. Anyone can run everything it ships on their own machine and infrastructure — no account, no vendor lock-in." />
      <div className="guide-paper">
        <div className="frame page-body">
          <div className="card-grid">
            {tiers.map((t) => (
              <article key={t.name} className="paper-card">
                <h2>{t.name}</h2>
                <p className="price">{t.price}</p>
                <p>{t.desc}</p>
                <ul className={t.roadmap ? "plain-list" : "check-list"}>
                  {t.items.map((i) => <li key={i}>{i}{t.roadmap && <span className="sr-only"> (not built)</span>}</li>)}
                </ul>
                {t.cta.href.startsWith("/")
                  ? <Link className="text-link" href={t.cta.href}>{t.cta.label}</Link>
                  : <a className="text-link" href={t.cta.href}>{t.cta.label}</a>}
              </article>
            ))}
          </div>
        </div>
      </div>
    </>
  );
}
