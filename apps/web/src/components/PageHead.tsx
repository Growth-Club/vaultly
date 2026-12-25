import type { ReactNode } from "react";
import { TileStrip } from "./Tiles";

export default function PageHead({ title, intro, children }: { title: string; intro: ReactNode; children?: ReactNode }) {
  return (
    <header className="page-head">
      <TileStrip />
      <div className="frame">
        <h1>{title}</h1>
        <p className="intro">{intro}</p>
        {children}
      </div>
    </header>
  );
}
