import Link from "next/link";
import { Scale } from "lucide-react";
import PageHead from "@/components/PageHead";
import { pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({
  title: "How Vaultly compares",
  description: "Capability matrix comparing Vaultly with Doppler, Infisical, 1Password and HashiCorp Vault for agent access, policy, audit and local encrypted development.",
  path: "/compare/",
});

const products = ["Vaultly", "Doppler", "Infisical", "1Password", "Vault"];

const rows = [
  ["Agent tools never return values (default)", "✓", "✗", "partial", "✗", "✗"],
  ["Owner-granted deploy / exec", "✓", "✗", "✗", "✗", "policy"],
  ["MCP server", "✓ 38 tools", "experimental", "partial", "✗", "✗"],
  ["Cloudflare D1 / R2 bootstrap", "✓", "✗", "✗", "✗", "✗"],
  ["Tamper-evident audit", "✓", "retention", "✓", "usage", "audit devices"],
  ["Local encrypted dev", "✓", "✗", "self-host", "✗", "self-host"],
  ["Secret versioning + rollback", "✓", "✓", "✓", "items", "KV v2"],
  ["Soft delete (trash)", "✓", "✗", "✗", "trash", "soft delete"],
  ["Secret references", "✓", "✓", "✓", "op://", "✗"],
  ["Free & open source", "✓ MIT", "limited", "core MIT", "✗", "BSL"],
];

/** Glyph cells get a text equivalent so screen readers do not announce "check mark". */
function Cell({ value }: { value: string }) {
  const glyph = value.startsWith("✓") ? "✓" : value.startsWith("✗") ? "✗" : null;
  if (!glyph) return <>{value}</>;
  const rest = value.slice(1).trim();
  return (
    <>
      <span aria-hidden="true">{glyph}</span>
      <span className="sr-only">{glyph === "✓" ? "Yes" : "No"}</span>
      {rest && <> {rest}</>}
    </>
  );
}

export default function Compare() {
  return (
    <>
      <PageHead eyebrow={<><Scale size={17} aria-hidden="true" />Compare</>} title="How Vaultly compares" intro="Capability matrix against the most common alternatives." />
      <div className="guide-paper">
        <div className="frame page-body">
          <div className="table-scroll" role="region" aria-labelledby="compare-caption" tabIndex={0}>
            <table className="matrix">
              <caption id="compare-caption">Vaultly capabilities compared with Doppler, Infisical, 1Password and HashiCorp Vault</caption>
              <thead>
                <tr>
                  <th scope="col">Capability</th>
                  {products.map((p) => <th scope="col" key={p}>{p}</th>)}
                </tr>
              </thead>
              <tbody>
                {rows.map(([capability, ...cells]) => (
                  <tr key={capability}>
                    <th scope="row">{capability}</th>
                    {cells.map((value, i) => <td key={products[i]} className={i === 0 ? "ours" : undefined}><Cell value={value} /></td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <p className="page-note">
            Vaultly withholds stored values from its MCP tools and agent-mode CLI, and deploy, maintenance scripts and Cloudflare changes need an owner grant.
            It does not isolate programs that run as your OS user. Read the <Link href="/security/#master-password">security model</Link> before you let an agent run code.
          </p>
        </div>
      </div>
    </>
  );
}
