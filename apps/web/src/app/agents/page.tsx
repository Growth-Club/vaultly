import Link from "next/link";
import CommandBlock from "@/components/CommandBlock";
import PageHead from "@/components/PageHead";
import Switch from "@/components/Switch";
import { pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({
  title: "Agent quickstart",
  description:
    "Connect Claude Code, Codex, Cursor or another MCP client to Vaultly. 43 tools with a policy check, none of which returns a stored value. Machine-readable docs at llms.txt.",
  path: "/agents/",
});

// Every released tool. A test in apps/cli compares this page with the program.
const surface = [
  ["Look", "allowed from the start", "vault_list · vault_keys · vault_meta · vault_status · vault_audit · vault_history · vault_trash_list · deploy_targets · receipt_list · project_check · policy_info"],
  ["Store and replace", "allowed from the start", "vault_add · vault_generate · vault_rotate · vault_import"],
  ["Undo", "allowed from the start", "vault_delete · vault_trash_restore · vault_rollback · vault_import_encrypted"],
  ["Read Cloudflare", "allowed from the start", "cf_health · cf_accounts · cf_account_label · cf_zones · cf_pages_projects · cf_workers_list · cf_worker_versions · cf_d1_list · cf_r2_list · cf_kv_list · cf_dns_list"],
  ["Ask the owner", "allowed from the start", "approval_request · approval_list · approval_cancel"],
  ["Deploy", "needs your grant", "deploy_target_adopt · deploy_target_preflight · deploy_target · deploy_target_exec"],
  ["Change or copy outside", "needs your grant", "cf_secrets · github_secret_sync · vercel_env_sync · vault_export_encrypted"],
  ["Session", "allowed from the start", "vault_unlock · vault_lock"],
];

export default function Agents() {
  return (
    <>
      <PageHead
        title="This site is for agents too"
        intro={
          <>
            Vaultly gives an agent a fixed set of typed MCP tools. Each one is checked against the owner&apos;s
            policy. If you are an agent reading this page, start with{" "}
            <Link href="/llms.txt">llms.txt</Link> and the{" "}
            <a href="https://github.com/Growth-Club/vaultly/blob/main/AGENTS.md">repository agent contract</a>.
          </>
        }
      />

      <div className="frame page-body">
        <section aria-labelledby="connect">
          <h2 id="connect">One command, 43 tools</h2>
          <p>
            Vaultly speaks MCP over stdio: your client starts <code>vaultly mcp</code> itself. Calls run as the
            agent named in the client&apos;s configuration, and no tool changes that name.
          </p>
          <div className="agent-connect">
            <div>
              <CommandBlock label="Claude Code" code="claude mcp add --scope user vaultly -- vaultly mcp" />
              <CommandBlock label="Codex" code="codex mcp add vaultly -- vaultly mcp" />
              <CommandBlock
                label="Cursor, Gemini CLI and others with mcpServers"
                code={'{\n  "mcpServers": {\n    "vaultly": { "command": "vaultly", "args": ["mcp"] }\n  }\n}'}
              />
              <p>
                <a href="https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/clients.md">VS Code, OpenCode, Zed and more</a>
              </p>
            </div>
            <div className="card">
              <h3>The rules</h3>
              <ul>
                <li>Never ask for a stored value. No tool returns one.</li>
                <li>Use <code>vault_keys</code> for names and expiry, <code>cf_health</code> to validate credentials.</li>
                <li>Deploy, run, Cloudflare writes and sync need an owner grant. A denial names it, and says when <code>approval_request</code> can help.</li>
                <li>If a call fails with <code>locked</code>, call <code>vault_unlock</code> once. If that fails, or the killswitch is on, stop and tell the owner.</li>
                <li>Report <code>targetId</code>, <code>status</code>, and safe error codes, never raw tokens.</li>
              </ul>
            </div>
          </div>
        </section>

        <section className="page-section" aria-labelledby="surface">
          <h2 id="surface">What an agent can call</h2>
          <p>Listing the names of a Worker&apos;s secrets with <code>cf_secrets</code> needs no grant. Setting or deleting one does.</p>
          <dl className="tool-groups">
            {surface.map(([group, permission, tools]) => (
              <div key={group}>
                <dt>
                  {group}
                  <span><Switch state={permission === "needs your grant" ? "off" : "on"} /> {permission}</span>
                </dt>
                <dd>{tools.split(" · ").map((tool) => <code key={tool}>{tool}</code>)}</dd>
              </div>
            ))}
          </dl>
        </section>

        <section className="page-section" aria-labelledby="machine">
          <h2 id="machine">Fetch, don&apos;t scrape</h2>
          <p>Pages are static HTML with no client-only content. These files are made for machines:</p>
          <ul className="plain-list">
            <li><Link href="/llms.txt">/llms.txt</Link>: the digest</li>
            <li><Link href="/sitemap.xml">/sitemap.xml</Link>: every page</li>
            <li><Link href="/robots.txt">/robots.txt</Link>: crawling rules</li>
            <li><Link href="/.well-known/security.txt">/.well-known/security.txt</Link>: disclosure</li>
          </ul>
        </section>
      </div>
    </>
  );
}
