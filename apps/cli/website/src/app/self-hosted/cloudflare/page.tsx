import Link from "next/link";
import Quickstart from "@/components/Quickstart";
import { pageMetadata } from "@/lib/site";

export const metadata = pageMetadata({ title: "Run Vaultly Platform on Cloudflare", description: "Deploy the self-hosted Vaultly Platform API to Cloudflare Workers with a Durable Object audit log, then connect your CLI over HTTPS.", path: "/self-hosted/cloudflare/" });

export default function CloudflarePlatform() {
  return <Quickstart
    product="Platform"
    title="Run Platform on Cloudflare."
    summary="Serve the Platform API over HTTPS and keep its audit events in a SQLite-backed Durable Object."
    prerequisites={<>Use a checkout of this repository with the <a href="https://github.com/Growth-Club/vaultly/tree/main/apps/platform">Platform app in apps/platform</a>, Node.js 22.12 or newer, and Wrangler access to your intended Cloudflare account. Install the <Link href="/docs/">Vaultly CLI</Link> on your desktop.</>}
    steps={[
      { id: "verify", title: "Check the Worker", body: "From apps/platform, install dependencies, test the API locally, and build the deployment bundle.", code: "npm ci\nnpm run test:worker\nnpm run check:worker" },
      { id: "access", title: "Configure viewer access", body: <>In this repository’s GitHub production environment, add the Cloudflare account ID, deployment token, and a random viewer token under these secret names. Keep the viewer token in your password manager for login. Tokens must be visible ASCII without spaces, and published example values (such as those starting with <code>replace-with-</code>) are refused. A distinct <code>PLATFORM_ADMIN_TOKEN</code> enables admin events; removing it and redeploying revokes admin access.</>, code: "CLOUDFLARE_ACCOUNT_ID\nCLOUDFLARE_API_TOKEN\nPLATFORM_TOKEN", label: "GitHub environment secret names" },
      { id: "deploy", title: "Deploy the service", body: "From an authenticated GitHub CLI session, start the production workflow. Its release log prints the workers.dev URL after checking health, viewer identity, and authenticated status.", code: "gh workflow run deploy-worker.yml --ref main\ngh run list --workflow deploy-worker.yml --limit 1", result: <>For local Wrangler deployment, follow the <a href="https://github.com/Growth-Club/vaultly/tree/main/apps/platform#cloudflare-workers">workstation instructions</a>.</> },
      { id: "connect", title: "Open the terminal dashboard", body: "Replace <HTTPS_URL> with your deployed URL. Enter the viewer token when prompted during login. At the Vaultly prompt, enter /platform status and confirm the owner prompt.", code: "VAULTLY_HUMAN_MODE=1 vaultly human approve\nVAULTLY_HUMAN_MODE=1 vaultly platform login --url <HTTPS_URL>\nVAULTLY_HUMAN_MODE=1 vaultly", result: "The command prints the connected URL, service status, and version." },
    ]}
    resources={[
      { href: "/self-hosted/", title: "Docker Compose setup" },
      { href: "https://github.com/Growth-Club/vaultly/tree/main/apps/platform#cloudflare-workers", title: "Worker operations" },
    ]}
  />;
}
