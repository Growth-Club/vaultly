"use client";

import { useRef, useState } from "react";
import { Copy, Check, Terminal } from "lucide-react";

export default function CommandBlock({ code, label = "Terminal" }: { code: string; label?: string }) {
  const codeRef = useRef<HTMLElement>(null);
  const [status, setStatus] = useState("Copy");

  async function copy() {
    try {
      await navigator.clipboard.writeText(code);
      setStatus("Copied");
    } catch {
      const selection = window.getSelection();
      if (selection && codeRef.current) {
        const range = document.createRange();
        range.selectNodeContents(codeRef.current);
        selection.removeAllRanges();
        selection.addRange(range);
      }
      setStatus("Copy selection manually");
    }
  }

  return (
    <div className="command">
      <div className="command-bar"><span><Terminal size={15} />{label}</span>
        <button type="button" onClick={copy} aria-live="polite">
          {status === "Copied" ? <Check size={14} /> : <Copy size={14} />}{status}
        </button>
      </div>
      <pre tabIndex={0}><code ref={codeRef}>{code}</code></pre>
    </div>
  );
}
