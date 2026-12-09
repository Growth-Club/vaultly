import Link from "next/link";
import { Bot, Braces, ShieldCheck, Terminal } from "lucide-react";
import CommandBlock from "@/components/CommandBlock";
import { pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({
  title: "Agent quickstart",
  description:
    "Vaultly is agent-native: 38 MCP tools, write-only credential access, a sealed policy, and machine-readable docs at llms.txt. Connect an agent in one config entry.",
  path: "/agents/",
});

const surface = [
  ["Metadata", "vault_list · vault_keys · vault_meta · vault_status · vault_audit · vault_history · vault_trash_list"],
  ["Write-only credentials", "vault_add · vault_delete · vault_generate · vault_rotate · vault_import · vault_export_encrypted · vault_import_encrypted"],
  ["Cloudflare discovery", "cf_accounts · cf_zones · cf_pages_projects · cf_workers_list · cf_d1_list · cf_kv_list · cf_dns_list · cf_health · cf_secrets"],
  ["Approved deployment", "deploy_targets · deploy_target_adopt · deploy_target_preflight · deploy_target_exec · deploy_target"],
  ["Policy", "policy_info"],
];

export default function Agents() {
  return (
    <>
      <header className="agent-hero frame">
        <p className="eyebrow"><Bot size={17} aria-hidden="true" /> Agent quickstart</p>
        <h1>This site is for agents too.</h1>
        <p className="intro">
          Vaultly is agent-native by construction: every capability is a typed MCP tool with a policy check
          and an audit entry. If you are an agent reading this page, start with{" "}
          <Link href="/llms.txt">llms.txt</Link> and the{" "}
          <a href="https://github.com/Growth-Club/vaultly/blob/main/AGENTS.md">repository agent contract</a>.
        </p>
        <div className="agent-links">
          <Link href="/llms.txt">llms.txt</Link>
          <Link href="/docs/">CLI quickstart</Link>
          <a href="https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/mcp-tools.md">MCP tools</a>
          <Link href="/security/">Security model</Link>
        </div>
      </header>

      <section className="section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">Connect</p>
            <h2>One config entry, 38 tools.</h2>
            <p>
              Vaultly speaks MCP over stdio. Point your client at <code>vaultly mcp</code>; the identity is set by
              the owner in the client config and cannot be changed by the agent.
            </p>
          </div>

          <div className="agent-grid">
            <article className="agent-card">
              <h2><Terminal size={19} aria-hidden="true" /> MCP configuration</h2>
              <p>Clients that use an <code>mcpServers</code> object accept this entry.</p>
              <CommandBlock
                label="mcp.json"
                code={'{\n  "mcpServers": {\n    "vaultly": { "command": "vaultly", "args": ["mcp"] }\n  }\n}'}
              />
            </article>

            <article className="agent-card">
              <h2><ShieldCheck size={19} aria-hidden="true" /> The rules</h2>
              <ul>
                <li>Never ask for a stored value. No tool returns one.</li>
                <li>Use <code>vault_keys</code> for names and expiry, <code>cf_health</code> to validate credentials.</li>
                <li>Deploy, run, Cloudflare writes and sync need an owner grant. A denial names the grant.</li>
                <li>If a call fails with <code>locked</code> or the killswitch, stop and tell the owner.</li>
                <li>Report <code>targetId</code>, <code>status</code>, and safe error codes, never raw tokens.</li>
              </ul>
            </article>
          </div>
        </div>
      </section>

      <section className="section tools-section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">Surface</p>
            <h2>What an agent can call.</h2>
          </div>
          <div className="agent-grid">
            {surface.map(([group, tools]) => (
              <article className="agent-card" key={group}>
                <h2><Braces size={18} aria-hidden="true" /> {group}</h2>
                <p>{tools}</p>
              </article>
            ))}
          </div>
        </div>
      </section>

      <section className="section">
        <div className="frame">
          <div className="section-head">
            <p className="eyebrow ink">Machine-readable</p>
            <h2>Fetch, don&apos;t scrape.</h2>
            <p>
              The site exposes stable machine entry points: <code>/llms.txt</code> for the digest,{" "}
              <code>/sitemap.xml</code> for every page, <code>/robots.txt</code> for crawling rules, and{" "}
              <code>/.well-known/security.txt</code> for disclosure. Pages are static HTML with no client-only content.
            </p>
          </div>
          <div className="agent-links">
            <Link href="/llms.txt">/llms.txt</Link>
            <Link href="/sitemap.xml">/sitemap.xml</Link>
            <Link href="/robots.txt">/robots.txt</Link>
            <Link href="/.well-known/security.txt">/.well-known/security.txt</Link>
          </div>
        </div>
      </section>
    </>
  );
}
