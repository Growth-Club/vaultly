import Link from "next/link";
import { Scale } from "lucide-react";
import PageHead from "@/components/PageHead";
import { REPO_URL, pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({
  title: "How Vaultly compares",
  description:
    "What an AI agent gets from Vaultly, 1Password, Infisical, Doppler, HashiCorp Vault and Varlock, who approves, where secrets are stored, and when each one fits better. With sources.",
  path: "/compare/",
});

// Every cell comes from the vendor's own documentation, linked in `sources`.
// Read it again before you change a cell, and update CHECKED.
const CHECKED = "23 December 2026";

const columns = ["What the agent gets", "Who approves", "Where secrets are stored", "Cost and licence", "Choose it when"];

const products: [name: string, ...cells: string[]][] = [
  [
    "Vaultly 1.2.4",
    "Names and results. Vaultly calls the provider itself. Scripts of your own, such as a Worker’s deploy, run with that project’s token.",
    "The owner grants an operation for a vault. This release cannot approve a single call.",
    "Encrypted files on your computer",
    "Free, MIT, no account",
    "Agents work on your own machine, and you deploy to Cloudflare.",
  ],
  [
    "1Password",
    "Its local Environments MCP server returns names, never values. An agent can read a mounted .env file.",
    "A prompt in the desktop app for each Environment, valid until 1Password locks",
    "Your 1Password account",
    "Commercial",
    "Your team already keeps its secrets there, or you need Windows.",
  ],
  [
    "Infisical",
    "Agent Vault (preview): a proxy adds the credential to the agent’s request. Its separate MCP server returns values unless you turn that off.",
    "Rules for each host, method and path",
    "Infisical Cloud or your own server",
    "MIT core. Enterprise features need a licence",
    "Agents call many different APIs, or a team needs sharing and dynamic secrets.",
  ],
  [
    "Doppler",
    "Values, as environment variables or through its experimental MCP server",
    "Change requests for configuration, on the Team plan",
    "Doppler’s cloud. On-premises on the Enterprise plan",
    "Free for 3 users, then paid by user",
    "A team wants one place for the configuration of many services.",
  ],
  [
    "HashiCorp Vault",
    "Its MCP server (beta) can read and write secrets, so values can reach the model",
    "Vault policies",
    "Your own server",
    "Business Source License 1.1. Each version becomes MPL 2.0 after four years",
    "You run infrastructure and need short-lived credentials, such as database users.",
  ],
  [
    "Varlock",
    "Placeholders, with a local proxy (early preview) that puts in the real value. A plain “varlock run” passes real values.",
    "Rules for each host, method and path. An approver is planned",
    "An encrypted local file, or a provider such as 1Password",
    "Free, MIT",
    "The agent must call an API that Vaultly has no operation for.",
  ],
];

const missing = [
  "A way to call any API with a stored credential. Vaultly has fixed operations for Cloudflare, GitHub Actions and Vercel.",
  "Shared vaults, single sign-on, or sync between your machines.",
  "A build for Windows or for Linux on ARM64.",
  "Rotation at the provider. Vaultly replaces its own copy; you issue the new credential yourself.",
  "Isolation from other programs that run as your OS user.",
];

const sources: [name: string, links: [label: string, href: string][]][] = [
  ["Vaultly", [["threat model", `${REPO_URL}/blob/main/apps/cli/docs/threat-model.md`], ["tools", `${REPO_URL}/blob/main/apps/cli/docs/mcp-tools.md`]]],
  ["1Password", [["Environments MCP server", "https://www.1password.dev/environments/mcp-server"], ["security for AI", "https://www.1password.dev/security-for-ai"]]],
  ["Infisical", [["Agent Vault", "https://infisical.com/platform/agent-vault"], ["MCP server", "https://github.com/Infisical/infisical-mcp-server"], ["licence", "https://github.com/Infisical/infisical"], ["dynamic secrets", "https://infisical.com/docs/documentation/platform/dynamic-secrets/overview"]]],
  ["Doppler", [["MCP server", "https://docs.doppler.com/docs/mcp"], ["pricing", "https://www.doppler.com/pricing"]]],
  ["HashiCorp Vault", [["MCP server", "https://developer.hashicorp.com/vault/docs/mcp-server/overview"], ["database credentials", "https://developer.hashicorp.com/vault/docs/secrets/databases"], ["licence", "https://github.com/hashicorp/vault/blob/main/LICENSE"]]],
  ["Varlock", [["proxy", "https://varlock.dev/guides/proxy/"], ["proxy rules", "https://varlock.dev/guides/proxy/rules/"]]],
];

export default function Compare() {
  return (
    <>
      <PageHead
        eyebrow={<><Scale size={17} aria-hidden="true" />Compare</>}
        title="How Vaultly compares"
        intro="The question that matters with an AI agent is what ends up in its hands: the credential, a stand-in, or only a result."
      />
      <div className="guide-paper">
        <div className="frame page-body">
          <div className="table-scroll" role="region" aria-labelledby="compare-caption" tabIndex={0}>
            <table className="matrix comparison">
              <caption id="compare-caption">From each vendor’s documentation, checked on {CHECKED}</caption>
              <thead>
                <tr>
                  <th scope="col">Product</th>
                  {columns.map((column) => <th scope="col" key={column}>{column}</th>)}
                </tr>
              </thead>
              <tbody>
                {products.map(([name, ...cells], row) => (
                  <tr key={name} className={row === 0 ? "ours" : undefined}>
                    <th scope="row">{name}</th>
                    {cells.map((cell, i) => <td key={columns[i]}>{cell}</td>)}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>

          <section className="page-section" aria-labelledby="missing">
            <h2 id="missing">What Vaultly does not have</h2>
            <ul className="plain-list">
              {missing.map((item) => <li key={item}>{item}</li>)}
            </ul>
            <p>Read the <Link href="/security/#master-password">security model</Link> before you let an agent run code.</p>
          </section>

          <section className="page-section" aria-labelledby="sources">
            <h2 id="sources">Sources</h2>
            <ul className="plain-list">
              {sources.map(([name, links]) => (
                <li key={name}>
                  {name}:{" "}
                  {links.map(([label, href], i) => (
                    <span key={href}>{i > 0 && ", "}<a href={href}>{label}</a></span>
                  ))}
                </li>
              ))}
            </ul>
            <p>These products change quickly. If a cell is wrong, <a href={`${REPO_URL}/issues`}>open an issue</a>.</p>
          </section>
        </div>
      </div>
    </>
  );
}
