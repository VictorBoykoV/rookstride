import Landscape from "./landscape";

function ease(t) {
  const x = Math.min(1, Math.max(0, t));
  return x * x * (3 - 2 * x);
}

// Project the swinging leaf onto the bridge. Its hinge stays fixed, the
// latch end rotates away from the viewer and comes to rest along the rail.
function Post({ x, y }) {
  return (
    <g transform={`translate(${x} ${y})`} strokeLinejoin="round">
      <path
        d="M-7 0v-62l7-6 7 6V0z"
        fill="#af582c"
        stroke="#192937"
        strokeWidth="3"
      />
      <path d="M-5-59h5v56h-5" fill="#edab59" />
      <path
        d="M-9-60L0-69 9-60v4H-9Z"
        fill="#364551"
        stroke="#172939"
        strokeWidth="2"
      />
      <path d="M-7-60L0-66 6-60Z" fill="#ffcc81" />
      <path d="M-8-9H8V0H-8Z" fill="#303841" stroke="#15202d" strokeWidth="2" />
      <path d="M-6-7h11" stroke="#9c9781" strokeWidth="2" />
    </g>
  );
}
function Gate({ signal, connected }) {
  const release = ease(signal / 0.22);
  const open = ease((signal - 0.17) / 0.62);
  // Project the posts onto the rock at x=122 and x=163. The open
  // gate lies along the far edge, meeting the first rail at x=185.
  const angle = (open * Math.PI) / 2;
  const dx = 0.8 * Math.cos(angle) + 1.3 * Math.sin(angle);
  const dy = open === 1 ? 0 : 0.32 * Math.cos(angle);
  const lower = ease((signal - 0.29) / 0.42);
  return (
    <g
      data-gate={connected ? "open" : "ready"}
      strokeLinejoin="round"
      transform="translate(122 164) scale(.73 1) translate(-177 -164)"
    >
      <g data-hinge="back-left">
        <Post x={177} y={164} />
        <g transform="translate(177 164)">
          <g
            data-leaf=""
            transform={`matrix(${dx} ${dy} 0 ${1 - 0.09 * open} 0 0)`}
          >
            <path d="M4-9H67V-53H4Z" fill="#2e201e" fillOpacity=".23" />
            <g stroke="#291f20" strokeWidth="3" fill="#c2773d">
              <path d="M9-48H61V-39H9ZM9-17H61V-8H9Z" />
              <path d="M8-13L55-51H65L17-10H8Z" fill="#efb56a" />
              <path d="M5-53H15V-5H5ZM56-53H66V-5H56Z" />
              <path d="M2-56H69V-46H2ZM2-14H69V-4H2Z" fill="#d38843" />
            </g>
            <path
              d="M3-54H67M3-12H67M19-21L48-45"
              stroke="#ffda91"
              strokeWidth="3"
            />
            {[-49, -9].map((y) => (
              <g key={y} transform={`translate(0 ${y})`}>
                <path d="M1-4H17L24 0 17 4H1Z" fill="#25333b" />
                <circle cx="14" r="1.8" fill="#e5c381" />
              </g>
            ))}
            <g
              data-bolt=""
              transform={`translate(${-19 * release} 0)`}
              stroke="#231f24"
              strokeWidth="2.6"
            >
              <path d="M49-35h27v7H49Z" fill="#ffcd60" />
              <path d="M51-36v-6h6v7" fill="#ffe4a5" />
            </g>
          </g>
        </g>
        <path d="M170 115h15M170 155h15" stroke="#26313a" strokeWidth="6" />
        {/* The receiving post retracts into its socket to clear the deck. */}
        <clipPath id="post-slot">
          <rect x={217} y={100} width={33} height={86} />
        </clipPath>
        <g clipPath="url(#post-slot)">
          <g data-catch="" transform={`translate(0 ${lower * 68})`}>
            <Post x={233} y={186} />
            <path d="M225 155h12" stroke="#47331e" strokeWidth="6" />
            <path d="M225 154h10" stroke="#ffc46e" strokeWidth="2" />
          </g>
        </g>
        <path d="M222 185H244" stroke="#233545" strokeWidth="5" />
      </g>
    </g>
  );
}

function OpenRoute({ signal, walk, pair }) {
  const progress = ease((signal - 0.45) / 0.55);
  const head = 146 + progress * 643;
  const fade = 1 - ease(walk / 0.14);
  const stops = pair ? [313, 640, 789] : [465, 789];
  return (
    <g className="signal-route" opacity={fade}>
      <defs>
        <radialGradient id="route-spark">
          <stop stopColor="#fff" />
          <stop offset=".22" stopColor="#dcffeb" />
          <stop offset=".58" stopColor="#65f2ca" stopOpacity=".6" />
          <stop offset="1" stopColor="#3fdbcb" stopOpacity="0" />
        </radialGradient>
      </defs>
      <path
        d={`M146 177H${head}`}
        stroke="#00bf9c"
        strokeWidth="11"
        opacity=".85"
      />
      <path d={`M146 177H${head}`} stroke="#e0ffed" strokeWidth="4.5" />
      {stops.map((x) => {
        const hit = ease((head + 12 - x) / 30);
        const flicker = Math.sin(Math.PI * ease((head + 12 - x) / 135));
        return (
          <g key={x} opacity={hit} transform={`translate(${x} 177)`}>
            <circle r={24 + flicker * 35} fill="url(#route-spark)" />
            <circle
              r={8 + flicker * 7}
              fill="#008567"
              stroke="#fff"
              strokeWidth="4"
            />
          </g>
        );
      })}
      <g transform={`translate(${head} 177)`}>
        <circle r="40" fill="url(#route-spark)" />
        <path d="M-14 0L-4-4L0-26L4-4L14 0L4 4L0 21L-4 4Z" fill="#fff" />
      </g>
    </g>
  );
}
export default function CrossingScene({ signal, ...scene }) {
  const { stage, p, mode } = scene;
  const connected = stage === 2;
  return (
    <div className="scenery">
      <Landscape {...scene}>
        <Gate signal={signal} connected={connected} />
        {connected && p < 0.14 && (
          <g data-light="">
            <OpenRoute signal={signal} walk={p} pair={mode === "two"} />
          </g>
        )}
      </Landscape>
    </div>
  );
}
