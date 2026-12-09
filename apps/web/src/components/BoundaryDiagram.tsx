"use client";

import { useRef } from "react";

/**
 * The credential boundary as an isometric cutaway. It is deliberately drawn
 * as SVG rather than WebGL: crisp text, no extra runtime, and the whole story
 * still reads when scripts or motion are unavailable.
 */
export default function BoundaryDiagram() {
  const panel = useRef<HTMLDivElement>(null);

  function tilt(event: React.PointerEvent<HTMLDivElement>) {
    const node = panel.current;
    if (!node) return;
    const box = node.getBoundingClientRect();
    const x = (event.clientX - box.left) / box.width - 0.5;
    const y = (event.clientY - box.top) / box.height - 0.5;
    node.style.setProperty("--rx", `${(-y * 4).toFixed(2)}deg`);
    node.style.setProperty("--ry", `${(x * 5).toFixed(2)}deg`);
  }

  function rest() {
    panel.current?.style.setProperty("--rx", "0deg");
    panel.current?.style.setProperty("--ry", "0deg");
  }

  return (
    <div className="diagram-panel" ref={panel} onPointerMove={tilt} onPointerLeave={rest}>
      <div className="diagram-head">
        <span className="diagram-dot" aria-hidden="true" />
        <span>live architecture</span>
        <span className="diagram-badge">write-only</span>
      </div>
      <div className="diagram-scene">
        <svg viewBox="0 0 760 620" role="img" aria-labelledby="boundary-title boundary-desc">
          <title id="boundary-title">The Vaultly credential boundary</title>
          <desc id="boundary-desc">
            An agent asks Vaultly for an operation. Vaultly applies the owner policy, unseals the vault only inside the boundary, and calls the provider. No credential path exists between the agent and the provider.
          </desc>
          <defs>
            <linearGradient id="scene-bg" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stopColor="#173528" />
              <stop offset=".55" stopColor="#0b1812" />
              <stop offset="1" stopColor="#07100c" />
            </linearGradient>
            <linearGradient id="plate-top" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stopColor="#2a5740" />
              <stop offset="1" stopColor="#133225" />
            </linearGradient>
            <linearGradient id="plate-hot" x1="0" y1="0" x2="1" y2="1">
              <stop offset="0" stopColor="#e5ff91" />
              <stop offset=".4" stopColor="#b9e85a" />
              <stop offset="1" stopColor="#6d9f39" />
            </linearGradient>
            <linearGradient id="vault-top" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0" stopColor="#355e49" />
              <stop offset="1" stopColor="#173a2a" />
            </linearGradient>
            <pattern id="iso-grid" width="46" height="46" patternUnits="userSpaceOnUse">
              <path d="M46 0H0V46" fill="none" stroke="#9fc9ad" strokeOpacity=".07" />
            </pattern>
            <filter id="soft-glow" x="-60%" y="-60%" width="220%" height="220%">
              <feGaussianBlur stdDeviation="9" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            <marker id="arrow-lime" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0 10 5 0 10z" fill="#d8ff57" />
            </marker>
            <marker id="arrow-coral" viewBox="0 0 10 10" refX="8" refY="5" markerWidth="6" markerHeight="6" orient="auto-start-reverse">
              <path d="M0 0 10 5 0 10z" fill="#ff7a5c" />
            </marker>
          </defs>

          <rect width="760" height="620" fill="url(#scene-bg)" />
          <rect width="760" height="620" fill="url(#iso-grid)" />
          <ellipse cx="360" cy="320" rx="290" ry="200" fill="#d8ff57" opacity=".055" filter="url(#soft-glow)" />

          {/* Connectors sit under the plates, like cables on a board. */}
          <path id="agent-to-vaultly" className="flow-line" d="M242 398 C 280 378 294 360 326 344" fill="none" stroke="#d8ff57" strokeWidth="2.4" strokeDasharray="8 8" markerEnd="url(#arrow-lime)" />
          <path id="vaultly-to-vault" className="flow-line" d="M358 368 C 366 407 374 438 384 468" fill="none" stroke="#d8ff57" strokeWidth="2.4" strokeDasharray="8 8" markerEnd="url(#arrow-lime)" />
          <path id="vaultly-to-provider" className="flow-line" d="M472 328 C 505 328 523 338 548 352" fill="none" stroke="#d8ff57" strokeWidth="2.4" strokeDasharray="8 8" markerEnd="url(#arrow-lime)" />
          <path id="agent-to-provider" className="flow-line blocked" d="M206 338 C 320 118 514 112 612 296" fill="none" stroke="#ff7a5c" strokeWidth="1.8" strokeDasharray="4 9" markerEnd="url(#arrow-coral)" />

          {/* Agent */}
          <g>
            <text x="150" y="300" textAnchor="middle" fill="#a9c7b6" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="2.4">CLAUDE CODE · CURSOR · CODEX</text>
            <polygon points="150,340 245,388 150,436 55,388" fill="url(#plate-top)" stroke="#4d8064" strokeWidth="1.2" />
            <polygon points="55,388 150,436 150,474 55,426" fill="#0b2017" stroke="#39624d" strokeWidth="1" />
            <polygon points="150,436 245,388 245,426 150,474" fill="#06130d" stroke="#39624d" strokeWidth="1" />
            <text x="150" y="383" textAnchor="middle" fill="#effaf2" fontSize="17" fontWeight="650" fontFamily="ui-sans-serif, system-ui, sans-serif" letterSpacing="2.6">AGENT</text>
            <text x="150" y="404" textAnchor="middle" fill="#93b6a2" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="1.8">MCP CLIENT</text>
          </g>

          {/* Vaultly */}
          <g filter="url(#soft-glow)">
            <polygon points="355,228 478,290 355,352 232,290" fill="url(#plate-hot)" stroke="#efffb8" strokeWidth="1.4" />
          </g>
          <polygon points="232,290 355,352 355,394 232,332" fill="#122b1f" stroke="#a8d06a" strokeWidth="1.2" />
          <polygon points="355,352 478,290 478,332 355,394" fill="#0a1c13" stroke="#a8d06a" strokeWidth="1.2" />
          <text x="355" y="279" textAnchor="middle" fill="#0b160d" fontSize="20" fontWeight="760" fontFamily="ui-sans-serif, system-ui, sans-serif" letterSpacing="3.2">VAULTLY</text>
          <text x="355" y="300" textAnchor="middle" fill="#2b451c" fontSize="10" fontWeight="650" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="2">POLICY + BROKER</text>
          <text x="355" y="205" textAnchor="middle" fill="#d8ff57" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="2.4">THE CREDENTIAL BOUNDARY</text>

          {/* Provider */}
          <g>
            <text x="600" y="272" textAnchor="middle" fill="#a9c7b6" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="2">APPROVED DESTINATIONS</text>
            <polygon points="600,300 698,350 600,400 502,350" fill="url(#plate-top)" stroke="#4d8064" strokeWidth="1.2" />
            <polygon points="502,350 600,400 600,438 502,388" fill="#0b2017" stroke="#39624d" strokeWidth="1" />
            <polygon points="600,400 698,350 698,388 600,438" fill="#06130d" stroke="#39624d" strokeWidth="1" />
            <text x="600" y="345" textAnchor="middle" fill="#effaf2" fontSize="14" fontWeight="650" fontFamily="ui-sans-serif, system-ui, sans-serif" letterSpacing="2.4">PROVIDERS</text>
            <text x="600" y="364" textAnchor="middle" fill="#93b6a2" fontSize="9.5" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="1.2">CLOUDFLARE · GITHUB · VERCEL</text>
          </g>

          {/* Vault */}
          <g>
            <path d="M290 492v38c0 24 45 43 100 43s100-19 100-43v-38" fill="#0b2017" stroke="#4d8064" strokeWidth="1.2" />
            <ellipse cx="390" cy="492" rx="100" ry="42" fill="url(#vault-top)" stroke="#6d9f7c" strokeWidth="1.2" />
            <ellipse cx="390" cy="492" rx="74" ry="30" fill="none" stroke="#b9e85a" strokeOpacity=".42" strokeWidth="1" strokeDasharray="5 7" />
            <path d="M382 474a8 8 0 0 1 16 0v7h3a2 2 0 0 1 2 2v10a2 2 0 0 1-2 2h-22a2 2 0 0 1-2-2v-10a2 2 0 0 1 2-2h3zm4 7h8v-7a4 4 0 0 0-8 0z" fill="#d8ff57" />
            <text x="390" y="531" textAnchor="middle" fill="#effaf2" fontSize="12" fontWeight="650" fontFamily="ui-sans-serif, system-ui, sans-serif" letterSpacing="2">ENCRYPTED VAULT</text>
            <text x="390" y="550" textAnchor="middle" fill="#93b6a2" fontSize="9.5" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="1.4">AES-256-GCM · LOCAL</text>
          </g>

          {/* Packet labels and blocked-path annotation */}
          <g className="diagram-chip">
            <rect x="250" y="405" width="98" height="28" rx="14" fill="#122b1f" stroke="#4d8064" />
            <text x="299" y="423" textAnchor="middle" fill="#c9e6d5" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace">request</text>
          </g>
          <g className="diagram-chip">
            <rect x="492" y="304" width="132" height="28" rx="14" fill="#122b1f" stroke="#4d8064" />
            <text x="558" y="322" textAnchor="middle" fill="#c9e6d5" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace">approved op</text>
          </g>
          <g>
            <rect x="330" y="116" width="154" height="30" rx="15" fill="#2a1611" stroke="#ff7a5c" strokeOpacity=".55" />
            <text x="407" y="135" textAnchor="middle" fill="#ff9b83" fontSize="10" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace">no credential path</text>
          </g>

          {/* Animated packets. Hidden when reduced motion is requested. */}
          <circle className="packet" r="4.5" fill="#d8ff57" filter="url(#soft-glow)">
            <animateMotion dur="4.6s" repeatCount="indefinite">
              <mpath href="#agent-to-vaultly" />
            </animateMotion>
          </circle>
          <circle className="packet" r="4.5" fill="#d8ff57" filter="url(#soft-glow)">
            <animateMotion dur="4.6s" begin="1.5s" repeatCount="indefinite">
              <mpath href="#vaultly-to-provider" />
            </animateMotion>
          </circle>
          <circle className="packet" r="4.5" fill="#b9e85a" filter="url(#soft-glow)">
            <animateMotion dur="5.4s" begin=".7s" repeatCount="indefinite">
              <mpath href="#vaultly-to-vault" />
            </animateMotion>
          </circle>

          <text x="68" y="570" fill="#5f806e" fontSize="9.5" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="1.4">VALUES NEVER CROSS</text>
          <text x="692" y="570" textAnchor="end" fill="#5f806e" fontSize="9.5" fontFamily="ui-monospace, SFMono-Regular, Menlo, monospace" letterSpacing="1.4">OPERATIONS DO</text>
        </svg>
      </div>
      <div className="diagram-legend">
        <span><i className="legend-line lime" aria-hidden="true" /> approved operation</span>
        <span><i className="legend-line coral" aria-hidden="true" /> blocked key path</span>
      </div>
    </div>
  );
}
