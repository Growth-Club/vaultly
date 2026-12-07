import Quickstart from "@/components/Quickstart";

export const metadata = { title: "Vaultly CLI quickstart", description: "Install Vaultly, create a local vault, and list a sample key from your coding agent." };

export default function Docs() {
  const tag = process.env.VAULTLY_RELEASE_TAG;
  const release = tag && /^v[0-9]+\.[0-9]+\.[0-9]+$/.test(tag) ? tag : undefined;
  return (
    <Quickstart
      product="CLI"
      title="Give your agent a local vault."
      summary="Install the CLI, create a sample credential, and ask your agent which keys it can use."
      prerequisites={<>Use {release ? "an Intel or Apple silicon Mac, or x86-64 Linux with glibc, with curl and Bash" : "a macOS or Linux desktop with Git and Rust 1.89 or newer"}. Unlock macOS Keychain or Linux Secret Service. Run the setup commands in your own interactive terminal.</>}
      steps={[
        {
          id: "install", title: "Install the CLI",
          body: release ? "Download the tagged installer. It verifies the archive checksum, installs Vaultly in ~/.local/bin, and opens the default terminal when you run vaultly." : "Build the CLI from the public repository. Cargo installs the executable in its bin directory, usually ~/.cargo/bin. Make sure that directory is on your PATH.",
          code: release ? `curl -fsSL https://github.com/Growth-Club/vaultly/releases/download/${release}/install-release.sh -o install-release.sh && bash install-release.sh ${release}\nexport PATH="$HOME/.local/bin:$PATH"\nvaultly` : "git clone https://github.com/Growth-Club/vaultly.git\ncd vaultly\ncargo +stable install --locked --path apps/cli/rust/crates/vaultly\nvaultly --version",
        },
        {
          id: "initialize", title: "Initialize your vault",
          body: "Approve owner operations, then create a master password. Accept the prompt to store it in your OS credential store so the agent can unlock the vault. If you already have a vault, skip initialization and keep your existing store.",
          code: "VAULTLY_HUMAN_MODE=1 vaultly human approve\nVAULTLY_HUMAN_MODE=1 vaultly init",
          result: <>If you skipped the credential-store prompt, run <code>VAULTLY_HUMAN_MODE=1 vaultly keychain store</code> before continuing.</>,
        },
        {
          id: "sample-key", title: "List a sample key",
          body: "Add this disposable sample to a demo vault. Run the list command in default agent mode to see what your agent can discover.",
          code: "VAULTLY_HUMAN_MODE=1 vaultly add demo -k EXAMPLE_TOKEN -v sample-only\nvaultly list demo --json",
          result: <>Look for <code>EXAMPLE_TOKEN</code> in the returned <code>keys</code> array. Run <code>vaultly</code> to open the interactive prompt. Press <code>/</code> to browse commands or type <code>/list demo --json</code> and press Enter.</>,
        },
        {
          id: "connect", title: "Connect your agent",
          body: "In your MCP client, add a stdio server with command vaultly and argument mcp. Clients that use an mcpServers JSON object accept this entry. Use the absolute executable path if your client has a different PATH.",
          code: '{\n  "mcpServers": {\n    "vaultly": { "command": "vaultly", "args": ["mcp"] }\n  }\n}', label: "MCP configuration",
          result: <>Reconnect the client and ask, “Use Vaultly to list the key names in the demo vault.” The response should include <code>EXAMPLE_TOKEN</code>.</>,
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
