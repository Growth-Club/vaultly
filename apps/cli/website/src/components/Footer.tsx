import Link from "next/link";

export default function Footer() {
  return (
    <footer className="site-footer">
      <div className="frame footer-inner">
        <Link className="wordmark" href="/">Vaultly</Link>
        <div className="footer-links">
          <Link href="/docs/">CLI guide</Link>
          <Link href="/self-hosted/">Platform guide</Link>
          <Link href="/security/">Security</Link>
          <Link href="/pricing/">Pricing</Link>
          <Link href="/compare/">Compare</Link>
          <Link href="/changelog/">Changelog</Link>
          <a href="https://github.com/Growth-Club/vaultly/issues">Support</a>
        </div>
      </div>
    </footer>
  );
}
