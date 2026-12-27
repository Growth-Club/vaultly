import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  output: "export",
  // Use the TypeScript 6 API in-process so static exports also work in builds
  // where detached compiler processes cannot pipe their configuration back.
  experimental: { useTypeScriptCli: false, workerThreads: true, cpus: 2 },
  images: { unoptimized: true },
  trailingSlash: true,
};

export default nextConfig;
