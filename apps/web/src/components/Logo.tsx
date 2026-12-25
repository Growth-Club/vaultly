/** One tile of the pattern with a keyhole. `public/logo.svg` is the same drawing. */
export default function Logo({ size = 32 }: { size?: number }) {
  return (
    <svg className="logo" viewBox="0 0 64 64" width={size} height={size} aria-hidden="true">
      <path className="logo-tile" d="M4 4h32a24 24 0 0 1 24 24v32H4Z" fill="#f2643d" />
      <path d="M31 12a12.6 12.6 0 0 1 6.1 23.7L43.1 53H18.9l6-17.3A12.6 12.6 0 0 1 31 12Z" fill="#231942" />
    </svg>
  );
}
