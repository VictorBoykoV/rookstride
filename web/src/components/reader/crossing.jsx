// Original Rookstride bridge and walk. SVG coordinates are in the 900 × 300
// illustration. The deck lies at y=178. Nothing here measures a deployment.
import { memo, useRef, useLayoutEffect } from "react";
const clamp = (x) => Math.min(1, Math.max(0, x));
const ease = (x) => {
  const t = clamp(x);
  return t * t * (3 - 2 * t);
};
const range = (n, f) => Array.from({ length: n }, (_, i) => f(i));
const mix = (a, b, t) => a + (b - a) * t;
const bridgeStart = 185,
  bridgeEnd = 783;
function spanPath(a, b, y, depth) {
  return `M${a} ${y}Q${(a + b) / 2} ${y - depth * 2} ${b} ${y}`;
}
function Footing({ x }) {
  return (
    <g transform={`translate(${x} 183)`}>
      <ellipse cy="101" rx="44" ry="2.5" fill="#273951" />
      <path d="M-18 2h36l8 97h-52Z" fill="#1b3242" />
      <path d="M-18 2h10l-4 97h-14Z" fill="#9c7058" />
      <path d="M-6 8H9L13 94H-9Z" fill="#355062" />
      <path d="M-25 0H25V15H-25ZM-30 91H30V101H-30Z" fill="#12232f" />
      <path d="M-24 10H23M-29 93H29" stroke="#94614b" strokeWidth="2" />
      {range(7, (i) => (
        <path
          key={i}
          d={`M${-19 - i} ${21 + i * 10}h${38 + 2 * i}`}
          stroke="#112435"
          strokeWidth="2.5"
        />
      ))}
      <path
        d="M-38 105h42m11 0h36m-72 4h27m11 4h13"
        stroke="#e7ba87"
        strokeWidth="1.5"
      />
    </g>
  );
}

// The pale engineering drawing stays behind each real piece until it lands.
const Plan = memo(function Plan({ piers }) {
  const edges = [bridgeStart, ...piers, bridgeEnd];
  return (
    <g
      data-plan=""
      stroke="#ffeed0"
      strokeWidth="2.8"
      fill="none"
      strokeDasharray="9 6"
    >
      <path
        d={[157, 178, 192]
          .map((y) => `M${bridgeStart} ${y}H${bridgeEnd}`)
          .join("")}
      />
      {edges.slice(1).map((b, i) => (
        <g key={b}>
          <path d={spanPath(edges[i], b, 266, 65)} />
          <path d={spanPath(edges[i], b, 277, 65)} />
          {range(7, (j) => {
            const t = (j + 1) / 8,
              x = mix(edges[i], b, t);
            return (
              <path
                key={j}
                d={`M${x} 157v21M${x} 192V${266 - 260 * t * (1 - t)}`}
                strokeWidth="1.6"
                strokeDasharray="4 3"
              />
            );
          })}
        </g>
      ))}
      {piers.map((x) => (
        <path key={x} d={`M${x - 17} 192l-10 90h54l-10-90Z`} />
      ))}
    </g>
  );
});
// A span is assembled from prefabricated steel sections. Each section
// contains its own piece of the parabolic lower chord and connected braces.
const Section = memo(function Section({ a, b, index, total }) {
  const width = (b - a) / total;
  const x = a + index * width;
  const h = (u) => 266 - 260 * u * (1 - u);
  const left = index / total,
    right = (index + 1) / total;
  const y = h(left),
    end = h(right);
  const control = y + (520 * left - 260) / (2 * total);
  const rib = `M${x} ${y}q${width / 2} ${control - y} ${width} ${end - y}`;
  const bays = Math.ceil(width / 23);
  return (
    <g strokeLinejoin="round">
      {range(bays, (i) => {
        const sx = x + (width * i) / bays,
          dx = width / bays;
        const sy = h((sx - a) / (b - a)),
          ey = h((sx + dx - a) / (b - a));
        return (
          <path
            key={i}
            d={`M${sx} 186V${sy}L${sx + dx / 2} 187L${sx + dx} ${ey}V186`}
            stroke="#182e3e"
            strokeWidth="3.6"
            fill="none"
          />
        );
      })}
      <g fill="none">
        <path
          d={rib}
          stroke="#102236"
          strokeWidth="17"
          transform="translate(0 4)"
        />
        <path d={rib} stroke="#ac3927" strokeWidth="10" />
        <path
          d={rib}
          stroke="#ff9767"
          strokeWidth="4"
          transform="translate(0 -4)"
        />
      </g>
      {range(bays, (i) => (
        <circle
          key={i}
          cx={x + (width * i) / bays}
          cy={h(left + i / (bays * total))}
          r="2.35"
          fill="#ffe7af"
        />
      ))}
      <path d={`M${x} 186h${width + 0.5}`} stroke="#102237" strokeWidth="20" />
      <path d={`M${x} 183h${width + 0.5}`} stroke="#c0402a" strokeWidth="9" />
      {range(bays, (i) => (
        <path
          key={i}
          d={`M${x + (i * width) / bays} 181l${width / (bays * 2)} 9 ${width / (bays * 2)}-9`}
          stroke="#ffba74"
          fill="none"
          strokeWidth="2.5"
        />
      ))}
      <path d={`M${x} 178h${width}`} stroke="#ffdb9c" strokeWidth="4" />
    </g>
  );
});
const Rail = memo(function Rail({ x, w }) {
  return (
    <g transform={`translate(${x} 176)`}>
      {range(5, (i) => (
        <path
          key={i}
          d={`M${(i * w) / 5} 0V-21`}
          strokeWidth="3"
          stroke="#142a3c"
        />
      ))}
      <path
        d={`M0 -21H${w + 1}M0 -10H${w + 1}`}
        strokeWidth="3.8"
        stroke="#162a3d"
      />
      <path d={`M0 -23H${w + 1}`} strokeWidth="2.2" stroke="#ffd292" />
      <circle
        cy="-23"
        r="4"
        fill="#ffdb98"
        strokeWidth="1.5"
        stroke="#142a3c"
      />
    </g>
  );
});
function Impact({ x, y, u, water }) {
  if (u < 0 || u >= 1) return null;
  return (
    <g
      transform={`translate(${x} ${y})`}
      opacity={1 - u * u}
      strokeLinecap="round"
    >
      {water && (
        <ellipse
          rx={30 + 90 * u}
          ry={3 + 6 * u}
          fill="none"
          stroke="#c6f6ff"
          strokeWidth="3"
        />
      )}
      <circle r={10 + u * 29} fill="#ffefbd" opacity={0.6 * (1 - u)} />
      {range(14, (i) => {
        const dx =
          (i % 2 ? 1 : -1) * (19 + (water ? 81 : 47) * u * (1 - i / 30));
        const dy =
          -(water ? 60 : 36) * (0.4 + (i % 4) / 5) * Math.sin(u * Math.PI) - 6;
        return (
          <path
            key={i}
            d={`M${dx} ${dy}l${Math.sign(dx) * 4} ${-8 + u * 13}`}
            stroke={
              water
                ? i % 3
                  ? "#fff6df"
                  : "#93e0f3"
                : i % 3
                  ? "#fff6aa"
                  : "#ff903e"
            }
            strokeWidth={water ? 4.5 : 3.6}
          />
        );
      })}
    </g>
  );
}
function Drop({ x, y, time, kind, left, children }) {
  if (time < 0) return null;
  const pier = kind === "pier",
    rail = kind === "rail";
  const f = clamp(time),
    free = 1 - f * f;
  const rebound = clamp((time - 1) * 3);
  const dy =
    -(pier ? 338 : rail ? 195 : 285) * free -
    13 * Math.sin(Math.PI * rebound) * (1 - rebound);
  // Lower the first beam straight down. Later approaches stay over the river.
  const travel = pier
    ? 0
    : Math.min(rail ? 80 : 136, Math.max(0, left - bridgeStart - 16));
  const dx = -travel * (1 - ease(f));
  const angle = !travel
    ? 0
    : (rail ? 17 : -22) * (1 - ease(f)) +
      3 * Math.sin(rebound * 2 * Math.PI) * (1 - rebound);
  return (
    <>
      <g
        data-part={kind}
        transform={`translate(${dx} ${dy}) rotate(${angle} ${x} ${y})`}
      >
        {time < 1 && (
          <g stroke="#fff9dc" strokeLinecap="round" opacity=".85">
            {[-17, 0, 17].map((n, i) => (
              <path
                key={i}
                d={`M${x + n} ${y - (pier ? 110 : 41)}l${pier ? 0 : -15} ${-35 - 15 * (i % 2)}`}
                strokeWidth={3 + (i % 2)}
              />
            ))}
          </g>
        )}
        {children}
      </g>
      {!rail && <Impact x={x} y={y} u={(time - 1) * 1.45} water={pier} />}
    </>
  );
}
function StepFoot({ phase, amplitude, far }) {
  const u = phase % 1;
  // The foot stays planted during the stance half. It lifts and moves
  // forward in a shallow arc during recovery.
  const lift = u > 0.5 ? Math.sin(2 * Math.PI * (u - 0.5)) : 0;
  const offset = u < 0.5 ? 1 - 4 * u : 2 * ease((u - 0.5) * 2) - 1;
  const ankle = 134 + amplitude * offset + (far ? -5 : 5),
    heel = 338 - 22 * lift;
  const hip = far ? 147 : 125;
  const shade = far ? "#273747" : "#111621";
  return (
    <g stroke={shade} strokeLinecap="round" strokeLinejoin="round">
      <path
        d={`M${hip} 288 Q${(ankle + hip) / 2 - 13} ${307 - 16 * lift} ${ankle} ${heel}`}
        fill="none"
        strokeWidth="13"
      />
      <path
        d={`M${ankle - 6} ${heel}h22l6 4h-29Z`}
        fill={shade}
        strokeWidth="5"
        transform={`rotate(${13 * lift} ${ankle} ${heel})`}
      />
    </g>
  );
}
const OriginalBody = memo(function OriginalBody() {
  return (
    <g
      dangerouslySetInnerHTML={{
        __html:
          '<path class="rook-body" fill="#EE3038" stroke="#141418" stroke-width="5" stroke-linejoin="round" d="M98 172 C75 196 73 250 86 278 C96 305 127 322 155 312 C180 308 190 281 187 255 C183 226 175 197 158 179 Z"/><path class="rook-scarf-tail" fill="#141418" d="M96 173 C76 170 62 180 39 181 L52 190 L36 196 L68 199 C84 195 101 188 106 184 Z"/>\n<path fill="#141418" d="M90 171 Q126 190 165 171 L172 186 Q131 205 89 188 Z"/>\n<path fill="none" stroke="#E9D3AF" stroke-width="10" d="M154 195 L102 268"/><g class="rook-satchel" fill="#F4F0E7" stroke="#141418" stroke-width="4" stroke-linejoin="round"><rect x="74" y="256" width="72" height="52" rx="10"/><path d="M75 260 L145 260 L141 279 Q110 289 79 280 Z"/><path fill="#C6A168" d="M104 275 L117 275 L117 291 L104 291 Z"/></g>\n<g class="rook-head" transform="translate(12 -2)"><path fill="#EE3038" d="M68 78 C55 89 46 109 46 130 C46 168 73 193 110 193 C145 193 170 169 175 145 L209 129 L174 114 C168 91 147 72 122 67 C107 47 89 40 65 43 L79 69 C75 72 71 75 68 78 Z"/><path fill="#FFFFFF" d="M126 83 C111 83 105 98 109 114 C112 131 123 141 137 135 C150 130 154 115 148 101 C144 89 136 83 126 83 Z"/><path fill="#141418" d="M144 108 A9 13 0 1 1 126 108 A9 13 0 1 1 144 108 Z"/></g>\n<g class="rook-lantern" fill="#C6A168" stroke="#141418" stroke-width="4"><path fill="none" d="M249 212 C249 196 273 196 273 212"/><path d="M243 214 L279 214 L285 227 L237 227 Z"/><path fill="#FFD782" d="M241 226 L277 226 L281 278 L238 278 Z"/><path fill="#FFF3CD" stroke="none" d="M259 244 C250 256 252 261 257 265 C265 266 269 257 259 244 Z"/><path fill="none" d="M249 227 L248 278 M270 227 L271 278"/><path d="M234 278 L284 278 L287 289 L232 289 Z"/></g><path class="rook-wing" fill="#EE3038" stroke="#141418" stroke-width="4" stroke-linejoin="round" d="M169 211 Q186 214 206 195 L218 182 L219 201 L231 191 L227 211 L238 207 Q223 243 194 248 Q176 246 169 231 Z"/>\n',
      }}
    />
  );
});
function Walker({ p }) {
  const rig = useRef(null);
  const moving = ease(p / 0.052) * ease((1 - p) / 0.066);
  const walk = p * 14;
  const x = 62 + 736 * p;
  const s =
    0.296 + 0.089 * (1 - ease(p / 0.19)) + 0.052 * ease((p - 0.86) / 0.14);
  const footRange = (736 / (s * 14 * 4)) * moving;
  const wave = Math.sin(2 * Math.PI * walk) * moving;
  const bob = 6 * (Math.cos(4 * Math.PI * walk) - 1) * moving;
  useLayoutEffect(() => {
    const part = (key, attr) =>
      rig.current
        .querySelector(".rook-" + key)
        ?.setAttribute("transform", attr);
    part("lantern", `translate(-22 0) rotate(${-wave * 11} 254 207)`);
    part("scarf-tail", `rotate(${wave * 9 - 7 * moving} 99 181)`);
    part("satchel", `translate(0 ${wave * 4}) rotate(${wave * 5} 105 266)`);
    part("head", `translate(12 -2) rotate(${wave * 2.3} 125 174)`);
  }, [wave, moving]);
  return (
    <g
      data-walker=""
      transform={`translate(${x} 178) scale(${s}) translate(-134 -345)`}
    >
      <ellipse cx="135" cy="345" rx="72" ry="7" fill="#0c1828" opacity=".44" />
      <StepFoot phase={walk + 0.5} amplitude={footRange} far />
      <StepFoot phase={walk} amplitude={footRange} />
      <g
        ref={rig}
        transform={`translate(0 ${bob}) rotate(${1.5 * wave + 3 * moving} 135 281)`}
      >
        <circle cx="238" cy="250" r="56" fill="#ffe183" opacity=".26" />
        <OriginalBody />
      </g>
    </g>
  );
}
export { Walker };

function Server({ x, on }) {
  return (
    <g transform={`translate(${x} 0)`}>
      <path
        d="M0 58V170"
        stroke="#fff9e8"
        strokeWidth="2.5"
        strokeDasharray="5 6"
      />
      <rect
        x="-18"
        y="169"
        width="36"
        height="30"
        rx="5"
        fill="#152736"
        stroke="#ffe2ad"
        strokeWidth="2"
      />
      {[0, 1].map((j) => (
        <g key={j}>
          <rect
            x="-12"
            y={175 + 10 * j}
            width="24"
            height="8"
            rx="1"
            fill="#f1e8d0"
          />
          <circle
            cx="7"
            cy={179 + 10 * j}
            r="2.7"
            fill={on ? "#148365" : "#aa4229"}
          />
        </g>
      ))}
    </g>
  );
}
export function Crossing({ piers, stage, p }) {
  const t = stage === 2 ? 1 : stage === 1 ? p : 0;
  const edges = [bridgeStart, ...piers, bridgeEnd];
  const pair = piers.length === 2;
  const plan = pair ? [2, 3, 2] : [3, 4];
  const assembled = t >= 0.91;
  return (
    <>
      {!assembled && (
        <g opacity={stage === 0 ? 0.86 : 0.57 * (1 - ease((t - 0.69) / 0.22))}>
          <Plan piers={piers} />
        </g>
      )}
      {stage > 0 && (
        <>
          {edges.slice(1).map((b, i) => {
            const a = edges[i],
              total = plan[i],
              w = (b - a) / total;
            const before = plan.slice(0, i).reduce((acc, n) => acc + n, 0);
            return range(total, (j) => {
              const n = before + j;
              const x = a + j * w;
              return (
                <g key={x}>
                  <Drop
                    x={x + w / 2}
                    y={186}
                    time={(t - 0.186 - 0.079 * n) / 0.121}
                    kind="span"
                    left={x}
                  >
                    <Section a={a} b={b} index={j} total={total} />
                  </Drop>
                  <Drop
                    x={x + w / 2}
                    y={162}
                    time={(t - 0.69 - 0.028 * n) / 0.081}
                    kind="rail"
                    left={x}
                  >
                    <Rail x={x} w={w} />
                  </Drop>
                </g>
              );
            });
          })}
          {piers.map((x, i) => (
            <Drop
              key={x}
              x={x}
              y={282}
              time={(t - i * 0.097) / 0.127}
              kind="pier"
            >
              <Footing x={x} />
            </Drop>
          ))}
          {t > 0.85 && (
            <path
              d={`M${bridgeStart} 185H${bridgeEnd}`}
              stroke="#ffd77c"
              strokeWidth="5.7"
              pathLength="1"
              strokeDasharray="1"
              strokeDashoffset={1 - clamp((t - 0.85) / 0.128)}
            />
          )}
          {t > 0.85 && t < 1 && (
            <Impact
              x={mix(bridgeStart, bridgeEnd, clamp((t - 0.85) / 0.128))}
              y={175}
              u={clamp((t - 0.9) / 0.1)}
            />
          )}
        </>
      )}
      {stage === 2 && (
        <g className="travel">
          <path
            d={`M${bridgeStart} 185H${bridgeEnd}`}
            stroke="#c94920"
            strokeWidth="7"
          />
          <path
            d={`M${bridgeStart} 185H${bridgeEnd}`}
            stroke="#fff7ae"
            strokeLinecap="round"
            strokeWidth="6"
            strokeDasharray="22 110"
            strokeDashoffset={-132 * 6 * p}
          />
          <path
            d={`M${bridgeStart} 193H${bridgeEnd}`}
            stroke="#baeff9"
            strokeWidth="4.9"
            strokeLinecap="round"
            strokeDasharray="12 96"
            strokeDashoffset={108 * 5 * p}
          />
        </g>
      )}
      {piers.map((x, i) => (
        <Server key={x} x={x} on={t >= 0.875 + 0.058 * i} />
      ))}
    </>
  );
}
