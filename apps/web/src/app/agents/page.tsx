import Link from "next/link";
import { Bot, Braces, ShieldCheck, Terminal } from "lucide-react";
import CommandBlock from "@/components/CommandBlock";
import { pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({
  title: "Agent quickstart",
  description:
    "Connect Claude Code, Codex, Cursor or another MCP client to Vaultly. 38 tools with a policy check, none of which returns a stored value. Machine-readable docs at llms.txt.",
  path: "/agents/",
});

// Every released tool. A test in apps/cli compares this page with the program.
const surface = [
  ["Look", "allowed from the start", "vault_list · vault_keys · vault_meta · vault_status · vault_audit · vault_history · vault_trash_list · deploy_targets · policy_info"],
  ["Store and replace", "allowed from the start", "vault_add · vault_generate · vault_rotate · vault_import"],
  ["Undo", "allowed from the start", "vault_delete · vault_trash_restore · vault_rollback · vault_import_encrypted"],
  ["Read Cloudflare", "allowed from the start", "cf_health · cf_accounts · cf_account_label · cf_zones · cf_pages_projects · cf_workers_list · cf_worker_versions · cf_d1_list · cf_r2_list · cf_kv_list · cf_dns_list"],
  ["Deploy", "needs your grant", "deploy_target_adopt · deploy_target_preflight · deploy_target · deploy_target_exec"],
  ["Change or copy outside", "needs your grant", "cf_secrets · github_secret_sync · vercel_env_sync · vault_export_encrypted"],
  ["Session", "allowed from the start", "vault_unlock · vault_lock"],
];

export default function Agents() {
  return (
    <>
      <header className="agent-hero frame">
        <p className="eyebrow"><Bot size={17} aria-hidden="true" /> Agent quickstart</p>
        <h1>This site is for agents too.</h1>
        <p className="intro">
          Vaultly gives an agent a fixed set of typed MCP tools. Each one is checked against the owner&apos;s
          policy. If you are an agent reading this page, start with{" "}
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
            <h2>One command, 38 tools.</h2>
            <p>
              Vaultly speaks MCP over stdio: your client starts <code>vaultly mcp</code> itself. Calls run as the
              agent named in the client&apos;s configuration, and no tool changes that name.
            </p>
          </div>

          <div className="agent-grid">
            <article className="agent-card">
              <h2><Terminal size={19} aria-hidden="true" /> Add the server</h2>
              <CommandBlock label="Claude Code" code="claude mcp add --scope user vaultly -- vaultly mcp" />
              <CommandBlock label="Codex" code="codex mcp add vaultly -- vaultly mcp" />
              <CommandBlock
                label="Cursor, Gemini CLI and others with mcpServers"
                code={'{\n  "mcpServers": {\n    "vaultly": { "command": "vaultly", "args": ["mcp"] }\n  }\n}'}
              />
              <p>
                <a className="text-link" href="https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/clients.md">VS Code, OpenCode, Zed and more</a>
              </p>
            </article>

            <article className="agent-card">
              <h2><ShieldCheck size={19} aria-hidden="true" /> The rules</h2>
              <ul>
                <li>Never ask for a stored value. No tool returns one.</li>
                <li>Use <code>vault_keys</code> for names and expiry, <code>cf_health</code> to validate credentials.</li>
                <li>Deploy, run, Cloudflare writes and sync need an owner grant. A denial names the grant.</li>
                <li>If a call fails with <code>locked</code>, call <code>vault_unlock</code> once. If that fails, or the killswitch is on, stop and tell the owner.</li>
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
            <p>Listing the names of a Worker&apos;s secrets with <code>cf_secrets</code> needs no grant. Setting or deleting one does.</p>
          </div>
          <div className="agent-grid">
            {surface.map(([group, permission, tools]) => (
              <article className="agent-card" key={group}>
                <h2><Braces size={18} aria-hidden="true" /> {group}</h2>
                <p><strong>{permission}</strong></p>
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
