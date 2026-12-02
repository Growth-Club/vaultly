import Nav from "@/components/Nav";
import Footer from "@/components/Footer";
import { Lock, FolderLock, Bot, FileText, Package, AlertTriangle } from "lucide-react";

export default function Security() {
  return (
    <main className="min-h-screen bg-bg text-fg">
      <Nav />
      <div className="pagehead"><h1>Security model</h1><p>What Vaultly protects against, and what it explicitly does not.</p></div>
      <div className="container py-12">
        <div className="grid md:grid-cols-2 lg:grid-cols-3 gap-6">
          {[
            { Icon: Lock, title: "Cryptography", desc: "AES-256-GCM with a 16-byte nonce, PBKDF2-SHA256 at 600k iterations. Master key is never stored." },
            { Icon: FolderLock, title: "Storage", desc: "Vault files are 0600, directory 0700. Atomic writes with fsync. Inter-process write lock. Hash-chained audit log." },
            { Icon: Bot, title: "Agent boundary", desc: "Agents cannot call get, env, plaintext export or generic run. Known secret values are scrubbed from captured subprocess output." },
            { Icon: FileText, title: "Audit", desc: "Every operation appended to a hash-chained log. Tampering detected by vaultly audit --verify." },
            { Icon: Package, title: "Supply chain", desc: "Source-built releases with per-artifact SHA-256 checksums, locked dependencies, minimal GitHub Actions permissions." },
            { Icon: AlertTriangle, title: "Threat model", desc: "Pages builds run without credentials; Worker tooling receives scoped Cloudflare credentials. Policy allowlists reduce prompt-injection impact but do not sandbox project scripts or prevent a compromised host." },
          ].map((c) => (
            <div key={c.title} className="glass rounded-2xl p-7">
              <div className="w-10 h-10 rounded-lg bg-emerald-500/10 border border-emerald-500/20 flex items-center justify-center mb-3 text-emerald-400"><c.Icon className="w-5 h-5" /></div>
              <h3 className="text-xl font-bold mb-2">{c.title}</h3>
              <p className="text-muted text-sm">{c.desc}</p>
            </div>
          ))}
        </div>
        <div className="mt-16">
          <h2 className="text-3xl font-bold mb-4">Verify a download</h2>
          <pre className="text-sm">sha256sum -c vaultly-&lt;target&gt;-v&lt;version&gt;.tar.gz.sha256
# The .sha256 file is attached to the matching GitHub Release.</pre>
        </div>
        <div className="mt-12">
          <h2 className="text-3xl font-bold mb-4">Disclosure</h2>
          <p className="text-muted">Report vulnerabilities via <a href="https://github.com/Growth-Club/vaultly/security/advisories/new" className="text-emerald-400">GitHub private vulnerability reporting</a>. We aim to respond within 72 hours.</p>
        </div>
      </div>
      <Footer />
    </main>
  );
}