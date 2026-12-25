/* The key-and-lock pattern. Colours come from the --tile-* tokens, so the
   pattern follows the theme. It is decoration: every use is aria-hidden. */

const SIZE = 100;

// One character per tile: a key, a keyhole, a ring, teeth, a quarter circle
// (1-4 give its corner), a half (l, r, t, b).
const HERO = ["hk2o1h", "o4hb3k", "1l3kho", "k3oh2t", "2h1rk4", "to4k1h"];
const STRIP = ["h2ko4l1hk3ot"];

function shape(kind: string, front: string, back: string) {
  switch (kind) {
    case "k":
      return (
        <>
          <circle cx="28" cy="50" r="22" className={front} />
          <circle cx="28" cy="50" r="9" className={back} />
          <path d="M48 43h46v29H84V57h-8v11H66V57H48Z" className={front} />
        </>
      );
    case "h":
      return <path d="M50 17a20 20 0 0 1 9.6 37.5L69 84H31l9.4-29.5A20 20 0 0 1 50 17Z" className={front} />;
    case "o":
      return (
        <>
          <circle cx="50" cy="50" r="36" className={front} />
          <circle cx="50" cy="50" r="15" className={back} />
        </>
      );
    case "t":
      return <path d="M0 100V60h20V40h20v20h20V20h20v40h20v40Z" className={front} />;
    case "l":
      return <path d="M0 0h50v100H0Z" className={front} />;
    case "r":
      return <path d="M50 0h50v100H50Z" className={front} />;
    case "b":
      return <path d="M0 50h100v50H0Z" className={front} />;
    default:
      return (
        <path
          d="M0 0h100A100 100 0 0 1 0 100Z"
          transform={`rotate(${(Number(kind) - 1) * 90} 50 50)`}
          className={front}
        />
      );
  }
}

/** No two neighbours share a background, and a shape never matches its own. */
function tiles(rows: string[]) {
  return rows.flatMap((row, y) =>
    [...row].map((kind, x) => {
      const back = (x + 2 * y) % 4;
      const front = (back + 1 + ((x * 2 + y) % 3)) % 4;
      return (
        <g key={`${x}-${y}`} transform={`translate(${x * SIZE} ${y * SIZE})`}>
          {/* Half a unit over the edge hides the hairline between tiles. */}
          <rect width={SIZE + 0.5} height={SIZE + 0.5} className={`tile-${back}`} />
          {/* Curves and halves turn now and then in the hero; see launch.css. */}
          {/[1-4lrb]/.test(kind)
            ? <g className="turn" style={{ animationDelay: `${-((x * 5 + y * 3) % 16)}s` }}>{shape(kind, `tile-${front}`, `tile-${back}`)}</g>
            : shape(kind, `tile-${front}`, `tile-${back}`)}
        </g>
      );
    }),
  );
}

export function HeroTiles() {
  return (
    <svg className="hero-tiles" viewBox="0 0 600 600" preserveAspectRatio="xMidYMid slice" aria-hidden="true">
      {tiles(HERO)}
    </svg>
  );
}

/** A single tile, as a picture next to text. */
export function Tile({ kind, back, front }: { kind: string; back: number; front: number }) {
  return (
    <svg className="tile" viewBox="0 0 100 100" aria-hidden="true">
      <rect width="100" height="100" className={`tile-${back}`} />
      {shape(kind, `tile-${front}`, `tile-${back}`)}
    </svg>
  );
}

/** One row of tiles that repeats across any width. */
export function TileStrip() {
  const width = STRIP[0].length * SIZE;
  return (
    <svg className="tile-strip" aria-hidden="true">
      <defs>
        <pattern id="strip" width={width} height={SIZE} patternUnits="userSpaceOnUse" patternTransform="scale(.56)">
          {tiles(STRIP)}
        </pattern>
      </defs>
      <rect width="100%" height="100%" fill="url(#strip)" />
    </svg>
  );
}
