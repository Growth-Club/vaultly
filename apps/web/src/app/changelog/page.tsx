import PageHead from "@/components/PageHead";
import { REPO_URL, pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({
  title: "Changelog",
  description: "Vaultly release notes: what changed in each CLI release, with dates and links to the GitHub releases.",
  path: "/changelog/",
});

const entries = [
  {
    ver: "v1.3.0", date: "2026-12-25", href: `${REPO_URL}/releases/tag/v1.3.0`,
    title: "Approve one exact action, and get a receipt",
    desc: "An agent without a grant can ask for one deploy, script or copy. You see what it would do and allow it once, or for up to 24 hours. Every important action ends with a receipt that says what the provider confirmed and whether it is safe to repeat. Adds permissions for each agent, vaultly.json for the credentials a project needs, vaultly health, vaultly demo, and setup for Codex, Gemini CLI, OpenCode and Zed. Owner commands no longer need human approve first. Deploys and copies were tested against simulated services, not real accounts. Some commands behave differently: read the upgrade steps in the release notes.",
  },
  {
    ver: "v1.2.4", date: "2026-12-09", href: `${REPO_URL}/releases/tag/v1.2.4`,
    title: "Agent boundary hardening and TLS root fix",
    desc: "Updates the TLS roots (v1.2.0 to v1.2.3 trust a distrusted root). Human mode needs an owner approval and a terminal; approvals expire and are confirmed with the master password. Deploys and Cloudflare changes are no longer default agent operations; like maintenance scripts, encrypted export and outbound sync, they need an owner grant in a sealed agent policy, and agent-mode overrides can only narrow it. Adoption pins package files, the vault format moves to v4 at first unlock (back up with 1.2.3 first), and Linux auto-unlock becomes an explicit opt-in. The changelog in the repository lists the upgrade steps.",
  },
  {
    ver: "v1.2.3", date: "2026-12-07", href: `${REPO_URL}/releases/tag/v1.2.3`,
    title: "One repository for CLI and Platform",
    desc: "The CLI and the self-hostable Platform now ship from one public repository. No CLI behaviour changed; the binaries are interchangeable with 1.2.2.",
  },
  {
    ver: "v1.2.2", date: "2026-12-02", href: `${REPO_URL}/releases/tag/v1.2.2`,
    title: "Linux credential-store unlock, history and trash",
    desc: "Linux auto-unlock uses an encrypted Secret Service session bound to the canonical vault store. Adds the interactive terminal, the human-only vaultly run, diff, secret versioning with rollback, soft-delete trash and in-vault secret references. GitHub and Vercel sync are no longer default agent operations.",
  },
  {
    ver: "v1.2.0", date: "2026-09-30", href: `${REPO_URL}/releases/tag/v1.2.0`,
    title: "First tagged release of the Rust port",
    desc: "Full Rust rewrite: CLI, MCP server, Cloudflare integration, deployment targets, D1/R2 bootstrap.",
  },
];

export default function Changelog() {
  return (
    <>
      <PageHead title="Changelog" intro="Release notes and updates." />
      <div className="frame page-body narrow">
        {entries.map((e) => (
          <article key={e.ver} className="card">
            <p className="card-meta">
              <span className="version-tag">{e.ver}</span>
              {e.date && <time dateTime={e.date}>{e.date}</time>}
            </p>
            <h2>{e.title}</h2>
            <p>{e.desc}</p>
            <a className="text-link" href={e.href}>{e.ver} release notes</a>
          </article>
        ))}
      </div>
    </>
  );
}
