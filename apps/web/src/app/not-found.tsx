import Link from "next/link";
import type { Metadata } from "next";
import PageHead from "@/components/PageHead";

export const metadata: Metadata = {
  title: "Page not found",
  description: "This page does not exist on the Vaultly website.",
};

export default function NotFound() {
  return (
    <>
      <PageHead title="Page not found." intro="The page you asked for does not exist or has moved." />
      <div className="frame page-body narrow">
        <div className="resources-inline">
          <Link className="text-link" href="/">Home</Link>
          <Link className="text-link" href="/docs/">CLI quickstart</Link>
          <Link className="text-link" href="/self-hosted/">Platform quickstart</Link>
          <Link className="text-link" href="/security/">Security model</Link>
        </div>
      </div>
    </>
  );
}
