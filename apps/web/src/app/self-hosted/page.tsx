import Link from "next/link";
import Quickstart from "@/components/Quickstart";
import { pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({ title: "Vaultly Platform quickstart", description: "Start the self-hosted Vaultly Platform service with Docker Compose and connect your CLI.", path: "/self-hosted/" });

export default function SelfHosted() {
  return (
    <Quickstart
      product="Platform"
      title="Host a shared event log for your team."
      summary="An optional service: it stores event labels, times and vault names, and no credentials. The CLI works without it. Start it, check its health, and connect your CLI with a viewer token."
      prerequisites={<>Fastest path: clone the repository, then run <code>./self-host.sh</code> from <code>apps/platform</code> — it generates tokens, builds and starts the service, and waits for health; the steps below remain the manual reference. For Cloudflare hosting, follow the <Link href="/self-hosted/cloudflare/">Cloudflare deployment guide</Link>. For manual Docker, you’ll need the <a href="https://github.com/Growth-Club/vaultly/tree/main/apps/platform">Platform app in this repository</a>, Docker Compose, and curl. The final step uses the <Link href="/docs/">Vaultly CLI</Link> and an unlocked desktop credential store.</>}
      steps={[
        {
          id: "configure", title: "Configure access",
          body: <>Clone the repository, then copy its environment template. <code>PLATFORM_TOKEN</code> is empty in the template: in your editor, set it to a long random viewer token. To record and read team events, uncomment <code>PLATFORM_ADMIN_TOKEN</code> and set a different random value; leave it commented for viewer-only setup.</>,
          code: "git clone https://github.com/Growth-Club/vaultly.git\ncd vaultly/apps/platform\ncp .env.example .env\nopenssl rand -hex 32   # run once per token",
          result: <>Save the tokens in your password manager. The service refuses to start while <code>PLATFORM_TOKEN</code> is empty, while a token is a published example value (such as one starting with <code>replace-with-</code>) or contains spaces or non-ASCII characters, or when both tokens are equal.</>,
        },
        {
          id: "start", title: "Start the service",
          body: <>Build and start the container from the checkout. Compose publishes port 8080 on loopback only (<code>127.0.0.1:8080</code>) and stores the manual audit log in a persistent volume. The image listens on all container interfaces (<code>PLATFORM_BIND=0.0.0.0</code>), so without Compose publish it with <code>-p 127.0.0.1:8080:8080</code>.</>,
          code: "docker compose up --build -d\ndocker compose ps",
          result: <>Without Compose: <code>docker build -t vaultly-platform .</code> then <code>docker run -d --env-file .env -p 127.0.0.1:8080:8080 -v platform-data:/data vaultly-platform</code>. For remote access, put a TLS reverse proxy in front instead of exposing port 8080.</>,
        },
        {
          id: "verify", title: "Verify service health",
          body: "Once the container is running, check its public health endpoint from the same machine.",
          code: "curl --fail --silent --show-error http://127.0.0.1:8080/health",
          result: <>A healthy instance returns <code>status</code> set to <code>ok</code> and its version. Admins read events with <code>GET /v1/admin/events</code>; each event has an <code>id</code>, and you page with <code>after=&lt;last id&gt;</code> until a page comes back empty.</>,
        },
        {
          id: "connect", title: "Connect the CLI",
          body: "In your own interactive desktop terminal on the service host (with Vaultly already initialized), approve owner operations and sign in. Enter the viewer token at the hidden prompt. Vaultly saves it in your OS credential store.",
          code: "VAULTLY_HUMAN_MODE=1 vaultly human approve\nVAULTLY_HUMAN_MODE=1 vaultly platform login --url http://127.0.0.1:8080\nVAULTLY_HUMAN_MODE=1 vaultly platform status --json",
          result: <>An authenticated status check reports <code>ok</code>. For remote clients, configure a TLS reverse proxy and use its HTTPS URL at login.</>,
        },
      ]}
      resources={[
        { href: "https://github.com/Growth-Club/vaultly/tree/main/apps/platform#self-hosted", title: "Platform API and admin events" },
        { href: "/docs/", title: "CLI setup guide" },
      ]}
    />
  );
}
