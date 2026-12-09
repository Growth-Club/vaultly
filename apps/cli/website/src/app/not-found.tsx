import Link from "next/link";
import type { Metadata } from "next";
import { CircleHelp } from "lucide-react";
import PageHead from "@/components/PageHead";

export const metadata: Metadata = {
  title: "Page not found",
  description: "This page does not exist on the Vaultly website.",
};

export default function NotFound() {
  return (
    <>
      <PageHead eyebrow={<><CircleHelp size={17} aria-hidden="true" />404</>} title="Page not found." intro="The page you asked for does not exist or has moved." />
      <div className="guide-paper">
        <div className="frame page-body narrow">
          <div className="resources-inline">
            <Link className="text-link" href="/">Home</Link>
            <Link className="text-link" href="/docs/">CLI quickstart</Link>
            <Link className="text-link" href="/self-hosted/">Platform quickstart</Link>
            <Link className="text-link" href="/security/">Security model</Link>
          </div>
        </div>
      </div>
    </>
  );
}
