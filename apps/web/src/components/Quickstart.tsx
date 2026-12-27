import type { ReactNode } from "react";
import Link from "next/link";
import CommandBlock from "./CommandBlock";
import GuideIndex from "./GuideIndex";
import PageHead from "./PageHead";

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
    <>
      <PageHead title={title} intro={summary} />
      <div className="guide-grid frame">
        <aside>
          <div className="guide-index">
            <GuideIndex key={steps.map(step => step.id).join("/")}
              items={steps.map(({ id, title }) => ({ id, title }))} />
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
    </>
  );
}
