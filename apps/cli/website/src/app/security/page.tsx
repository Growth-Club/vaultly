import { Lock, FolderLock, Bot, FileText, Package, AlertTriangle, ShieldCheck } from "lucide-react";
import CommandBlock from "@/components/CommandBlock";
import PageHead from "@/components/PageHead";
import { REPO_URL, pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({
  title: "Security model",
  description: "What Vaultly protects against and what it does not: encryption, the agent boundary, owner grants, where the master password is stored, audit, and how to verify a download.",
  path: "/security/",
});

const cards = [
  { Icon: Lock, title: "Cryptography", desc: "AES-256-GCM with a 16-byte nonce, PBKDF2-SHA256 at 600k iterations. The derived vault key stays in memory and is never written to disk." },
  { Icon: FolderLock, title: "Storage", desc: "Vault files are 0600, directory 0700. Atomic writes with fsync. Inter-process write lock. Hash-chained audit log." },
  { Icon: Bot, title: "Agent boundary", desc: "Agents cannot call get, env, plaintext export or generic run, and never receive stored values. By default they can list key names, write or delete credentials and read Cloudflare metadata. Deploys (including target adoption and preflight), maintenance scripts, Cloudflare changes, encrypted export and outbound sync each need an owner grant in the sealed agent policy. An agent-supplied policy override can only narrow it. Known secret values are scrubbed from captured subprocess output." },
  { Icon: ShieldCheck, title: "Owner approval", desc: "Human-only commands need VAULTLY_HUMAN_MODE=1, an interactive terminal and an owner approval. Approvals expire after 15 minutes by default, are refused in agent mode and are confirmed with the master password typed in the terminal. Reading values, changing the policy and re-opening after the killswitch also need the typed password." },
  { Icon: FileText, title: "Audit", desc: "Every operation appended to a hash-chained log. Tampering detected by vaultly audit --verify." },
  { Icon: Package, title: "Supply chain", desc: "Source-built releases with per-artifact SHA-256 checksums, locked dependencies, SHA-pinned GitHub Actions with minimal permissions, and signed build-provenance attestations from v1.2.4." },
];

export default function Security() {
  return (
    <>
      <PageHead eyebrow={<><ShieldCheck size={17} aria-hidden="true" />Security</>} title="Security model" intro="What Vaultly protects against, and what it explicitly does not." />
      <div className="guide-paper">
        <div className="frame page-body">
          <section aria-labelledby="protections">
            <h2 id="protections">Protections</h2>
            <div className="card-grid">
              {cards.map((c) => (
                <article key={c.title} className="paper-card">
                  <c.Icon className="product-icon" aria-hidden="true" />
                  <h3>{c.title}</h3>
                  <p>{c.desc}</p>
                </article>
              ))}
            </div>
          </section>

          <section className="page-section" aria-labelledby="master-password">
            <h2 id="master-password">Where the master password lives</h2>
            <p>
              If you store the master password in your OS credential store, the MCP server and agent-mode CLI can unlock the vault without asking you.
              That convenience has a cost: the credential store protects the password from other users, not from other programs running as you.
            </p>
            <ul className="plain-list">
              <li><strong>Linux:</strong> the password is an item in your login Secret Service keyring. While the keyring is unlocked, any process running as your user can read it over the session bus.</li>
              <li><strong>macOS:</strong> the password is an item in your login keychain under the default access list, which trusts the vaultly binary that created it. Other programs trigger a keychain prompt.</li>
            </ul>
            <p>
              On Linux, agent auto-unlock is therefore off until you opt in: <code>keychain store</code> shows this warning and asks you to confirm.
            </p>
            <p>
              Vaultly’s policy limits what an agent can ask Vaultly to do. It does not sandbox code the agent can run as your user, including repository build and deploy scripts.
              An agent running as your OS user with access to your terminal or desktop session is a trusted operator: the expiring approval and the sealed policy raise the bar, but they do not stop a program that can read the stored master password.
              If an agent can execute code, run it as a separate OS user or in a sandbox that cannot reach your keyring or <code>~/.vaultly</code>, and grant <code>deploy</code> only for repositories whose scripts you have reviewed.
            </p>
          </section>

          <section className="page-section" aria-labelledby="limits">
            <h2 id="limits"><AlertTriangle className="inline-icon" aria-hidden="true" />Threat model limits</h2>
            <p>Pages builds run without credentials; Worker tooling receives scoped Cloudflare credentials. Adoption pins package.json, .npmrc and the lockfile, but not the files those scripts run, so whoever can edit the repository controls the deploy. In agent mode the CLI ignores proxy settings for provider requests. Policy allowlists reduce prompt-injection impact but do not sandbox project scripts or protect a compromised host. Releases up to v1.2.3 trust a distrusted TLS root; upgrade to v1.2.4 when it is released.</p>
          </section>

          <section className="page-section" aria-labelledby="verify">
            <h2 id="verify">Verify a download</h2>
            <p>Download the <code>.tar.gz</code> archive and its matching <code>.sha256</code> file from the same GitHub Release into one directory, then check the archive. A checksum detects a corrupted download. Both files come from the same release, so it does not prove who built them.</p>
            <CommandBlock label="Linux" code={"sha256sum -c vaultly-<target>-v<version>.sha256"} />
            <CommandBlock label="macOS" code={"shasum -a 256 -c vaultly-<target>-v<version>.sha256"} />
            <p>From v1.2.4, each archive and <code>install-release.sh</code> also carry a signed build-provenance attestation that proves this repository’s release workflow built them. With the GitHub CLI logged in, the installer checks it automatically; set <code>VAULTLY_REQUIRE_ATTESTATION=1</code> to make a missing check an error.</p>
            <CommandBlock label="GitHub CLI" code={"gh attestation verify install-release.sh --repo Growth-Club/vaultly \\\n  --signer-workflow Growth-Club/vaultly/.github/workflows/release.yml"} />
          </section>

          <section className="page-section" aria-labelledby="disclosure">
            <h2 id="disclosure">Disclosure</h2>
            <p>Report vulnerabilities via <a href={`${REPO_URL}/security/advisories/new`}>GitHub private vulnerability reporting</a>. We aim to respond within 72 hours.</p>
          </section>
        </div>
      </div>
    </>
  );
}
