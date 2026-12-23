import Link from "next/link";
import Quickstart from "@/components/Quickstart";
import { pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({ title: "Vaultly CLI quickstart", description: "Install Vaultly, create a local vault, and list a sample key from your coding agent.", path: "/docs/" });

export default function Docs() {
  const tag = process.env.VAULTLY_RELEASE_TAG;
  const release = tag && /^v[0-9]+\.[0-9]+\.[0-9]+$/.test(tag) ? tag : undefined;
  return (
    <Quickstart
      product="CLI"
      title="Give your agent a local vault."
      summary="Install the CLI, create a sample credential, and ask your agent which keys it can use."
      prerequisites={<>Use {release ? "an Intel or Apple silicon Mac, or x86-64 Linux with glibc 2.34 or newer (for example Ubuntu 22.04, Debian 12 or RHEL 9), with curl and Bash" : "a macOS or Linux desktop with Git and Rust 1.89 or newer"}. Unlock macOS Keychain or Linux Secret Service. Run the setup commands in your own interactive terminal.</>}
      steps={[
        {
          id: "install", title: "Install the CLI",
          body: release ? "Download the tagged installer. It verifies the archive checksum, installs Vaultly in ~/.local/bin, and opens the default terminal when you run vaultly." : "Build the CLI from the public repository. Cargo installs the executable in its bin directory, usually ~/.cargo/bin. Make sure that directory is on your PATH.",
          code: release ? `curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/${release}/install-release.sh -o install-release.sh && bash install-release.sh ${release}\nexport PATH="$HOME/.local/bin:$PATH"\nvaultly` : "git clone https://github.com/Growth-Club/vaultly.git\ncd vaultly\ncargo +stable install --locked --path apps/cli/rust/crates/vaultly\nvaultly --version",
        },
        {
          id: "initialize", title: "Initialize your vault",
          body: "Create a master password, then approve owner operations by typing it again, then store it in your OS credential store so the agent can unlock the vault. Run the three commands in this order; if you accepted the credential-store question during init, the last command simply stores it again. If you already have a vault, skip init and keep your existing store.",
          code: "VAULTLY_HUMAN_MODE=1 vaultly init\nVAULTLY_HUMAN_MODE=1 vaultly human approve\nVAULTLY_HUMAN_MODE=1 vaultly keychain store",
          result: <>The approval lasts 15 minutes; run <code>human approve</code> again when a later owner command asks for it. On Linux, <code>keychain store</code> asks you to opt in after a warning: other programs running as your OS user can read a stored master password. See the <Link href="/security/#master-password">security model</Link>.</>,
        },
        {
          id: "sample-key", title: "List a sample key",
          body: "Add a disposable sample to a demo vault. Vaultly asks for the value at a hidden prompt; type any placeholder, such as sample-only. Then run the list command in default agent mode to see what your agent can discover.",
          code: "VAULTLY_HUMAN_MODE=1 vaultly add demo EXAMPLE_TOKEN\nvaultly list demo --json",
          result: <>Look for <code>EXAMPLE_TOKEN</code> in the returned <code>keys</code> array. Run <code>vaultly</code> to open the interactive prompt. Press <code>/</code> to browse commands or type <code>/list demo --json</code> and press Enter.</>,
        },
        {
          id: "connect", title: "Connect your agent",
          body: <>Your client starts <code>vaultly mcp</code> itself; you do not run it. Use the line for your client. For Cursor, Gemini CLI, VS Code, OpenCode or Zed, see the <a href="https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/clients.md">client guide</a>. Use the absolute path of <code>vaultly</code> if the client has a different PATH.</>,
          code: "claude mcp add --scope user vaultly -- vaultly mcp   # Claude Code\ncodex mcp add vaultly -- vaultly mcp                 # Codex",
          result: <>Reconnect the client and ask, “Use Vaultly to list the key names in the demo vault.” The answer should include <code>EXAMPLE_TOKEN</code>. Reading names and storing keys is allowed from the start. For deployments, continue with the <a href="https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/cloudflare.md">Cloudflare guide</a>.</>,
        },
      ]}
      resources={[
        { href: "https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/cli-reference.md", title: "CLI reference" },
        { href: "https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/mcp-tools.md", title: "MCP tools" },
        { href: "https://github.com/Growth-Club/vaultly/blob/main/apps/cli/docs/cloudflare.md", title: "Cloudflare setup" },
        { href: "/security/", title: "Security model" },
      ]}
    />
  );
}
