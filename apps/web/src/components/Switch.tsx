export type SwitchState = "on" | "off" | "none";

/** A picture of a permission. The text next to it always says the same thing. */
export default function Switch({ state }: { state: SwitchState }) {
  return (
    <svg className={`switch switch-${state}`} viewBox="0 0 46 28" width="46" height="28" aria-hidden="true">
      <rect className="switch-track" x="1.25" y="1.25" width="43.5" height="25.5" rx="12.75" />
      {state === "none"
        ? <path className="switch-cross" d="m18 9 10 10m0-10L18 19" />
        : <circle className="switch-knob" cx={state === "on" ? 32 : 14} cy="14" r="8.5" />}
    </svg>
  );
}
