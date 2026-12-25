"use client";

import { useEffect, useRef, useState, type ReactNode } from "react";
import { Check, Pause, Play, X } from "lucide-react";
import Switch from "./Switch";

type Example = {
  tab: string;
  call: string;
  granted: boolean;
  steps: [ask: string, check: string, use: string, record: string];
  result: string;
};

// Simplified, but only what release 1.3.0 does.
const EXAMPLES: Example[] = [
  {
    tab: "Check",
    call: "cf_health",
    granted: true,
    steps: ["“Does the Cloudflare token work?”", "On from the start", "Vaultly asks Cloudflare itself", "Name and outcome, no value"],
    result: "The token works. The agent never saw it.",
  },
  {
    tab: "Deploy",
    call: "deploy_target",
    granted: true,
    steps: ["“Deploy the website.”", "You granted deploys for this vault", "Vaultly runs the deploy with the token", "Name and outcome, no value"],
    result: "Deployed. The agent gets the address.",
  },
  {
    tab: "Export",
    call: "vault_export_encrypted",
    granted: false,
    steps: ["“Export the whole vault.”", "You have not granted this", "Nothing runs", "The refusal is recorded too"],
    result: "Policy denied. The agent gets a reason.",
  },
];

const NAMES = ["Ask", "Check", "Use", "Record"];
const DONE = NAMES.length + 1;
const STEP_MS = 950;
const HOLD_MS = 3600;

/**
 * The tiles with a request playing on top. It renders finished, so it is
 * complete without JavaScript and for people who ask for reduced motion.
 */
export default function HeroStage({ children }: { children: ReactNode }) {
  const stage = useRef<HTMLDivElement>(null);
  const [example, setExample] = useState(0);
  const [step, setStep] = useState(DONE);
  const [playing, setPlaying] = useState(true);
  const [visible, setVisible] = useState(false);

  useEffect(() => {
    const element = stage.current;
    if (!element) return;
    const observer = new IntersectionObserver(([entry]) => setVisible(entry.isIntersecting));
    observer.observe(element);
    return () => observer.disconnect();
  }, []);

  useEffect(() => {
    if (!playing || !visible) return;
    const still = window.matchMedia("(prefers-reduced-motion: reduce)");
    const timer = setTimeout(() => {
      if (still.matches) return;
      if (step < DONE) {
        setStep(step + 1);
      } else {
        setExample((example + 1) % EXAMPLES.length);
        setStep(1);
      }
    }, step < DONE ? STEP_MS : HOLD_MS);
    return () => clearTimeout(timer);
  }, [example, step, playing, visible]);

  function choose(index: number) {
    setExample(index);
    setStep(DONE);
    setPlaying(false);
  }

  const { call, granted, steps, result } = EXAMPLES[example];
  const done = step >= DONE;

  return (
    <div ref={stage} className="hero-stage" data-playing={playing && visible}>
      {children}
      <div className="demo" role="group" aria-label="Example requests">
        <div className="demo-bar">
          {EXAMPLES.map(({ tab }, index) => (
            <button key={tab} type="button" aria-pressed={index === example} onClick={() => choose(index)}>{tab}</button>
          ))}
          <button
            type="button"
            className="demo-play"
            aria-label={playing ? "Pause the animation" : "Play the animation"}
            onClick={() => setPlaying(!playing)}
          >
            {playing ? <Pause size={17} aria-hidden="true" /> : <Play size={17} aria-hidden="true" />}
          </button>
        </div>
        <p className="demo-call"><span>agent calls</span> <code>{call}</code></p>
        <ol className="demo-steps">
          {NAMES.map((name, index) => (
            <li key={name} className={step > index ? "shown" : undefined}>
              <span className="demo-mark">
                {index === 1
                  ? <Switch state={granted && step > 1 ? "on" : "off"} />
                  : index === 2 && !granted
                    ? <X size={18} aria-hidden="true" />
                    : <Check size={18} aria-hidden="true" />}
              </span>
              <span><strong>{name}</strong>{steps[index]}</span>
            </li>
          ))}
        </ol>
        <p className={`demo-result ${granted ? "allowed" : "denied"}${done ? " shown" : ""}`}>{result}</p>
      </div>
    </div>
  );
}
