import type { ReactNode } from "react";

export default function PageHead({ eyebrow, title, intro }: { eyebrow: ReactNode; title: string; intro: ReactNode }) {
  return (
    <header className="guide-head frame">
      <p className="eyebrow">{eyebrow}</p>
      <h1>{title}</h1>
      <p className="intro">{intro}</p>
    </header>
  );
}
