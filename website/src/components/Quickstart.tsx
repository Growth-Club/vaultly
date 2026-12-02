import type { ReactNode } from "react";
import Link from "next/link";
import { BookOpen } from "lucide-react";
import CommandBlock from "./CommandBlock";
import Footer from "./Footer";
import Nav from "./Nav";

type Step = {
  id: string;
  title: string;
  body: ReactNode;
  code: string;
  label?: string;
  result?: ReactNode;
};

type QuickstartProps = {
  product: string;
  title: string;
  summary: string;
  prerequisites: ReactNode;
  steps: Step[];
  resources: { href: string; title: string }[];
};

export default function Quickstart({ product, title, summary, prerequisites, steps, resources }: QuickstartProps) {
  return (
    <div className="launch">
      <Nav />
      <main>
        <header className="guide-head frame">
          <p className="eyebrow"><BookOpen size={17} />{product} quickstart</p>
          <h1>{title}</h1>
          <p className="intro">{summary}</p>
        </header>
        <div className="guide-paper">
          <div className="guide-grid frame">
            <aside>
              <div className="guide-index">
                <p className="eyebrow ink">On this page</p>
                <ol>{steps.map(step => <li key={step.id}><a href={'#' + step.id}>{step.title}</a></li>)}</ol>
                <Link href={product === "CLI" ? "/self-hosted/" : "/docs/"} className="text-link">
                  {product === "CLI" ? "Platform quickstart" : "CLI quickstart"}
                </Link>
              </div>
            </aside>
            <div className="guide-content">
              <div className="prerequisites"><h2>Before you begin</h2><p>{prerequisites}</p></div>
              <ol className="steps">{steps.map((step, i) => (
                <li key={step.id} id={step.id}>
                  <div className="step-heading"><span aria-hidden="true">{i + 1}</span><h2>{step.title}</h2></div>
                  <p>{step.body}</p>
                  <CommandBlock code={step.code} label={step.label} />
                  {step.result && <p className="result">{step.result}</p>}
                </li>
              ))}</ol>
              <section className="resources"><h2>Further reading</h2>
                <div>{resources.map(r => <a className="text-link" key={r.href} href={r.href}>{r.title}</a>)}</div>
              </section>
            </div>
          </div>
        </div>
      </main>
      <Footer />
    </div>
  );
}
