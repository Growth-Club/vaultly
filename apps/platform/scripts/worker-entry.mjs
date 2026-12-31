// The release workflow must request the verified Blood entry explicitly.
export const bloodEntry = "cloudflare/blood.mjs";

export function workerEntry(args) {
  if (args.length === 1 && args[0] === "--blood") return [bloodEntry];
  throw new Error("Usage: npm run release:worker -- --blood");
}
