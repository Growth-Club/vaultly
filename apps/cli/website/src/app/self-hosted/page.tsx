import Link from "next/link";
import Quickstart from "@/components/Quickstart";

export const metadata = { title: "Vaultly Platform quickstart", description: "Start the self-hosted Vaultly Platform service with Docker Compose and connect your CLI." };

export default function SelfHosted() {
  return (
    <Quickstart
      product="Platform"
      title="Run your team’s control plane."
      summary="Start the self-hosted service, verify its health, and connect your CLI with a viewer token."
      prerequisites={<>For Cloudflare hosting, follow the <Link href="/self-hosted/cloudflare/">Cloudflare deployment guide</Link>. For Docker, you’ll need the <a href="https://github.com/Growth-Club/vaultly/tree/main/apps/platform">Platform app in this repository</a>, Docker Compose, and curl. The final step uses the <Link href="/docs/">Vaultly CLI</Link> and an unlocked desktop credential store.</>}
      steps={[
        {
          id: "configure", title: "Configure access",
          body: <>Clone the repository, then copy its environment template. In your editor, replace <code>PLATFORM_TOKEN</code> with a long random viewer token. Set a different random <code>PLATFORM_ADMIN_TOKEN</code> for recording and reading team events, or remove that line for viewer-only setup.</>,
          code: "git clone https://github.com/Growth-Club/vaultly.git\ncd vaultly/apps/platform\ncp .env.example .env",
          result: <>Use your password manager to generate and save the tokens. Finish editing <code>.env</code> before starting the service.</>,
        },
        {
          id: "start", title: "Start the service",
          body: "Build and start the container from the checkout. Compose publishes port 8080 on loopback and stores the manual audit log in a persistent volume.",
          code: "docker compose up --build -d\ndocker compose ps",
        },
        {
          id: "verify", title: "Verify service health",
          body: "Once the container is running, check its public health endpoint from the same machine.",
          code: "curl --fail --silent --show-error http://127.0.0.1:8080/health",
          result: <>A healthy instance returns <code>status</code> set to <code>ok</code> and its version.</>,
        },
        {
          id: "connect", title: "Connect the CLI",
          body: "In your own interactive desktop terminal on the service host, approve owner operations and sign in. Enter the viewer token at the hidden prompt. Vaultly saves it in your OS credential store.",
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
