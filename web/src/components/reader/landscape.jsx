// Rookstride · Original Alpine crossing. Landscape and bridge geometry are
// deterministic. The sky, route and guide respond to a shared playhead.
import { memo } from "react";
const map = "/brand/rook-map.svg";
const celebrate = "/brand/rook-celebrate.svg";
const build = "/brand/rook-builder.svg";
import { Crossing, Walker } from "./crossing";

const sequence = (n, draw) => Array.from({ length: n }, (_, i) => draw(i));
function noise(t) {
  const x = Math.sin(t * 154.33 + 0.81) * 23994.831;
  return x - Math.floor(x);
}
function Trees({ from, to, y, range, size, color, seed = 0 }) {
  return (
    <g fill={color}>
      {sequence(Math.ceil((to - from) / 3), (i) => {
        const f = (i * 3) / (to - from),
          x = from + i * 3,
          base = y + range * f;
        const height = size * (0.38 + noise(i + seed) * 0.62),
          scale = height / 100;
        return (
          <use
            key={i}
            href="#spruce"
            transform={`translate(${x} ${base + 4}) scale(${scale * (0.66 + noise(i * 4) * 0.4)} ${scale})`}
          />
        );
      })}
    </g>
  );
}
const Valley = memo(function Valley() {
  return (
    <>
      <defs>
        <linearGradient id="sky" x2="0" y2="1">
          <stop stopColor="#95bac4" />
          <stop offset=".34" stopColor="#ffdeb0" />
          <stop offset=".63" stopColor="#f5aa72" />
          <stop offset="1" stopColor="#ffdbad" />
        </linearGradient>
        <linearGradient id="river" x2="0" y2="1">
          <stop stopColor="#f3b883" />
          <stop offset=".46" stopColor="#90bbbc" />
          <stop offset="1" stopColor="#395770" />
        </linearGradient>
        <linearGradient id="rock" x2=".2" y2="1">
          <stop stopColor="#3e5762" />
          <stop offset="1" stopColor="#101d31" />
        </linearGradient>
        <pattern
          id="ink"
          width="5"
          height="5"
          patternUnits="userSpaceOnUse"
          patternTransform="rotate(26)"
        >
          <path stroke="#203645" opacity=".36" strokeWidth="1" d="M1 0V6" />
        </pattern>
        <pattern
          id="paper"
          width="101"
          height="83"
          patternUnits="userSpaceOnUse"
        >
          {sequence(500, (i) => (
            <path
              key={i}
              d={`M${noise(i) * 101} ${noise(888 + i) * 83}h${noise(23 + i) * 1.9}`}
              strokeWidth=".85"
              stroke={i % 2 ? "white" : "#141b22"}
              opacity=".13"
            />
          ))}
        </pattern>
        <path
          id="spruce"
          d="M-2 1L-2-12 -18-9 -12-16 -21-14 -9-32 -18-28 -6-46 -13-42 -9-51 -15-47 -5-63 -9-60 -3-77 -6-75 0-100 6-75 3-77 10-59 6-61 15-47 8-49 14-38 7-44 18-28 10-32 21-13 12-17 17-9 2-13 2 1Z"
        />
        <g id="house">
          <path d="M0 0v-19l10-10 10 10V0" fill="#fbda9a" />
          <path d="M20 0v-19h18V0" fill="#455566" />
          <path d="M-4-18l14-14h18l14 14H20L10-28 0-18" fill="#9b483b" />
          <path d="M4-9v-6h4v6m4 0v-6h4v6" fill="#21374a" />
          <path d="M23-8v-7h4v7m5 0v-7h4v7" fill="#ffcd7c" />
        </g>
      </defs>
      <rect width="900" height="300" fill="url(#sky)" />
      <circle cx="487" cy="90" r="77" fill="#ffdf9b" opacity=".24" />
      <circle cx="487" cy="90" r="61" fill="#fff4c8" />
      <path
        fill="#fff3d2"
        opacity=".84"
        d="M0 22H100l21 7h79l34 7H0zm329 24h71l16-6h57l48 9H298zm182-25h88l9-3h74l27 9H489zm84 47 76-8 27-14h73l28-9h110v34zm-389 7h101l30 4H175zm127 18 37-9h112l34 9z"
      />
      <path
        d="M0 66L143 86 254 47 324 93 369 68 397 98 430 93 458 128 495 95 516 109 581 65 628 85 697 51 740 97 825 74 900 100V230H0Z"
        fill="#d9a184"
      />
      <path
        d="M0 99L85 78 117 56 155 70 220 14 230 23 239 20 282 54 300 46 316 61 331 58 373 106 393 111 407 126 421 123 478 176 582 84 610 104 661 71 678 79 717 33 742 44 758 10 794 47 810 38 860 65 900 40V223H0Z"
        fill="#847a81"
      />
      <path
        d="M84 110L155 70 220 14 196 58 197 72 164 99 176 77 141 103 135 95 100 128zm139-71 16-19 43 34 18-8 16 15 15-3 42 48-39-24-13 7-28-21-9 15-34-27 10 24-32-37-15 24zM505 158l77-74-8 29-51 38zm104-23 52-64 2 20 54-58-13 46-27 15-12 30-23-7zm113-60 36-65-5 36-11 7-17 34 10-4-32 32zm40-52 32 24 16-9 50 27-60-5-12 20-8-27z"
        fill="#ffdfb7"
      />
      <path
        d="M122 116L220 14 203 86 271 152 239 72 270 99 294 80 359 133 339 91 410 151 418 143 492 207H22zm480 61 115-144-11 43 19-15-1 22 34-73-2 41 50 55-5-44 99 33v127H538Z"
        fill="url(#ink)"
      />
      <path
        d="M0 85L87 97 144 77 193 120 251 89 292 126 305 119 365 165 388 161 500 207 576 154 612 168 695 116 736 124 836 59 900 45V244H0Z"
        fill="#54677a"
      />
      <path
        d="m79 174 167-80-51 50 76-33-33 37 54-22 55 38-71-24-55 60zm519 16 138-66 25 4 92-53-86 71-18-3-78 44z"
        fill="#b1a19a"
        opacity=".64"
      />
      <path
        d="M0 161L269 174 397 213 477 227 616 172 754 131 900 139V242H0Z"
        fill="#627d82"
      />
      <Trees from={-5} to={356} y={118} range={93} size={35} color="#3e5e68" />
      <Trees
        from={600}
        to={915}
        y={209}
        range={-112}
        size={39}
        color="#3e5e68"
        seed={23}
      />
      <path d="M0 112L360 208 454 239 600 205 900 97V263H0Z" fill="#3f6069" />
      <path
        d="M0 127L232 165 289 204 443 240 465 261H0zm900 10-153 10-97 51-163 44-22 19H900Z"
        fill="#294657"
      />
      <path d="M0 233H900V300H0Z" fill="url(#river)" />
      <g fill="#ffe2a5" opacity=".78">
        {sequence(52, (i) => (
          <rect
            key={i}
            x={460 + noise(5 * i) * 115 - 58}
            y={233 + i * 1.25}
            width={noise(i + 8) * 65 + 8}
            height={noise(i) * 1.7}
          />
        ))}
      </g>
      <g stroke="#22445a" opacity=".56">
        {sequence(50, (i) => (
          <path
            key={i}
            d={`M${168 + noise(9 * i) * 550} ${231 + i * 1.38}h${noise(i + 8) * 94 + 8}`}
          />
        ))}
      </g>
      <path
        d="m0 141 178 21 183 68-110 3 62 6-97 9-84-6zm900-25-144 64-174 55 106 1-37 9 148 13 101-46z"
        fill="#1f3948"
      />
      <path d="M802 180v-76h26v76" fill="#fed497" />
      <path d="M817 180v-76h11v76" fill="#354455" />
      <path d="M799 105l16-58 16 58z" fill="#263447" />
      <path d="M810 127v-13m11 13v-13" stroke="#6e4031" strokeWidth="4" />
      <path d="M815 45V31" stroke="#253446" strokeWidth="2" />
      <path d="M815 32l21 5-21 3" fill="#c2342a" />
      {sequence(7, (i) => (
        <use
          href="#house"
          key={i}
          transform={`translate(${755 + i * 22} ${178 - noise(i) * 18}) scale(${0.68 + noise(i * 3) * 0.47})`}
        />
      ))}
    </>
  );
});

const Banks = memo(function Banks() {
  return (
    <>
      <path
        d="M0 166L95 165 130 159 171 165 188 175 200 197 173 227 178 266 143 273 103 300H0ZM900 158L787 169 761 188 777 229 757 258 778 266 802 300H900Z"
        fill="#111e2c"
      />
      <path
        d="M0 173L85 168 124 161 159 166 184 175 192 188 160 196 142 213 87 237 112 198 20 212ZM900 159L781 173 759 191 815 184 801 199 839 197 854 179Z"
        fill="#d99664"
      />
      <path
        d="M0 187L125 186 160 191 192 188 177 202 162 217 93 268 127 295 74 300H0ZM900 170L802 190 839 209 797 224 790 245 836 258 824 270 900 300Z"
        fill="url(#rock)"
      />
      <path
        d="M0 182L130 182 170 189 197 190 149 194 118 239 122 206 48 215ZM900 180L795 189 840 207 809 222 891 216Z"
        fill="url(#ink)"
      />
      <path
        data-cliff=""
        d="M49 178L88 172 123 165 153 169 185 176 188 182 149 186 104 182Z"
        fill="#ebb47a"
      />
      <path d="M91 173l30-8 18 3-24 1zm69 3 18 1-8 3-22-1z" fill="#f6d294" />
      <path d="M174 195l15-3-13 16-16 5zm-32 3 7 2-16 25-8-1z" fill="#4c6268" />
      <Trees from={-4} to={29} y={178} range={3} size={150} color="#162a36" />
      <Trees
        from={848}
        to={914}
        y={183}
        range={-19}
        size={140}
        color="#102433"
      />
      <Trees
        from={0}
        to={242}
        y={222}
        range={110}
        size={56}
        color="#0d1e2d"
        seed={10}
      />
      <Trees
        from={694}
        to={901}
        y={337}
        range={-125}
        size={78}
        color="#0e1e2b"
        seed={35}
      />
      <path d="M0 212L213 300H0zm900-11L728 300H900Z" fill="#0e1e2b" />
      <g fill="#0d1a28">
        <use href="#spruce" transform="translate(32 309) scale(1.7)" />
        <use href="#spruce" transform="translate(881 312) scale(1.88)" />
        <use href="#spruce" transform="translate(839 304) scale(1.34)" />
        <use href="#spruce" transform="translate(114 301) scale(.92)" />
      </g>
      <rect width="900" height="300" fill="url(#paper)" opacity=".79" />
    </>
  );
});
const columns = { two: [313, 640], single: [465] };
// Lights follow the same playhead as the walk, including pause and skip.
function Birds({ t }) {
  return (
    <g
      className="sky-birds"
      transform={`translate(${375 + 224 * t} ${88 - 18 * Math.sin(t * Math.PI)})`}
      stroke="#24374a"
      strokeLinecap="round"
      fill="none"
    >
      {[
        [0, 0, 1],
        [-32, 11, 0.86],
        [-48, -7, 0.66],
        [-78, 5, 0.75],
      ].map(([x, y, s], i) => {
        const tip = 5 + Math.sin(t * Math.PI * 32 - i * 1.3) * 6;
        return (
          <path
            key={i}
            strokeWidth={2.6}
            transform={`translate(${x} ${y + 2 * Math.sin(t * 30 - i)}) scale(${s}) rotate(-7)`}
            d={`M-14 ${-tip}Q-5 -7 0 1Q5 -7 14 ${-tip}`}
          />
        );
      })}
    </g>
  );
}
function Light({ stage, p }) {
  const built = stage === 2 ? 1 : stage === 1 ? ease((p - 0.79) / 0.21) : 0;
  const opening =
    stage === 1 ? Math.sin(Math.PI * ease((p - 0.845) / 0.155)) : 0;
  const walk = stage === 2 ? p : 0;
  const dawn = ease((walk - 0.38) / 0.58);
  const pulse =
    Math.sin((walk - 0.71) * Math.PI * 7) ** 2 *
    ease((walk - 0.7) / 0.06) *
    ease((1 - walk) / 0.07);
  return (
    <>
      <defs>
        <linearGradient id="blue-hour">
          <stop stopColor="#1c3157" />
          <stop offset="1" stopColor="#34294d" />
        </linearGradient>
        <radialGradient id="lantern-light">
          <stop stopColor="#fffadc" stopOpacity="1" />
          <stop offset=".3" stopColor="#ffca56" stopOpacity=".77" />
          <stop offset="1" stopColor="#ffa52c" stopOpacity="0" />
        </radialGradient>
      </defs>
      <rect
        width="900"
        height="300"
        fill="url(#blue-hour)"
        opacity={0.31 - 0.11 * built - 0.2 * dawn}
      />
      <g className="town" opacity={built}>
        <circle
          cx="813"
          cy="116"
          r={118 + 56 * dawn + 48 * pulse + 78 * opening}
          fill="url(#lantern-light)"
          opacity={0.63 + 0.14 * dawn + 0.18 * pulse + 0.2 * opening}
        />
        <g className="arrival" transform="translate(815 118)">
          {sequence(12, (i) => (
            <path
              key={i}
              stroke="#fff3aa"
              strokeWidth={3.4}
              opacity={0.55 + 0.42 * opening}
              strokeLinecap="round"
              transform={`rotate(${30 * i})`}
              d={`M0 -29v-${(i % 2 ? 13 : 23) + 22 * opening + 8 * pulse}`}
            />
          ))}
          {opening > 0 && (
            <circle
              r={24 + ease((p - 0.845) / 0.155) * 82}
              fill="none"
              stroke="#ffefae"
              strokeWidth={3}
              opacity={opening}
            />
          )}
          <path
            d="M0-29Q3-3 22 0Q3 3 0 29Q-3 3-22 0Q-3-3 0-29"
            fill="#fffae1"
          />
        </g>
        <path stroke="#fff8b6" strokeWidth="6" d="M810 127v-13m11 13v-13" />
        {sequence(5, (i) => (
          <g
            key={i}
            transform={`translate(${755 + i * 22} ${178 - noise(i) * 18}) scale(${0.68 + noise(i * 3) * 0.47})`}
            opacity={0.66 + 0.34 * ease((walk - 0.6 - 0.042 * i) / 0.12)}
          >
            <circle
              cx="9"
              cy="-11"
              r={19 + 14 * dawn}
              fill="url(#lantern-light)"
            />
            <path d="M4-9v-6h4v6m4 0v-6h4v6" fill="#fff4af" />
          </g>
        ))}
      </g>
      {dawn > 0 && (
        <g opacity={dawn} fill="#fff7be">
          {sequence(14, (i) => (
            <path
              key={i}
              transform={`translate(${712 + noise(i) * 157} ${133 - 115 * noise(i + 2) - 21 * dawn}) scale(${0.32 + noise(12 + i) * 0.42 + pulse * 0.36})`}
              d="M-9 0Q0 0 0-13Q0 0 9 0Q0 0 0 13Q0 0-9 0"
            />
          ))}
        </g>
      )}
    </>
  );
}
function ease(t) {
  t = Math.max(0, Math.min(t, 1));
  return t * t * (3 - 2 * t);
}
function FilterBoat({ p, pair, second = false }) {
  const arrive = second ? 0.68 : 0.335;
  const start = arrive - 0.277,
    end = arrive + 0.17;
  if (p < start || p > end) return null;
  const sail = ease((p - start) / (end - start));
  const x = pair
    ? (second ? 412 : 367) + sail * 128
    : (second ? 536 : 232) + sail * 150;
  const y = 278 + Math.sin(p * 28) * 2;
  const fly = ease((p - arrive + 0.113) / 0.113);
  const hit = ease((p - arrive) / 0.061);
  const sx = (1 - fly) * (95 + 736 * (arrive - 0.113)) + fly * x,
    sy = 148 + fly * (y - 148 - 35) - 21 * Math.sin(fly * Math.PI);
  return (
    <g
      className="ad-boat"
      data-pass={second ? 2 : 1}
      opacity={ease((p - start) / 0.062) * ease((end - p) / 0.069)}
    >
      <g
        transform={`translate(${x} ${y}) rotate(${2 * Math.sin(p * 31) - 8 * Math.sin(hit * Math.PI)})`}
      >
        <path
          d="M-73 9h115M-91 16h38m16 0h33"
          stroke="#ffebcb"
          strokeWidth="2.7"
        />
        <path
          d="M-62-8H65L41 9H-44Z"
          fill="#192c3d"
          stroke="#182134"
          strokeWidth="3"
        />
        <path d="M-58-5H60L51 1H-51Z" fill="#dc5935" />
        <path d="M-38-9V-62M38-9V-59" stroke="#182a3a" strokeWidth="4" />
        <rect
          x="-45"
          y="-56"
          width="90"
          height="43"
          rx="6"
          fill={hit > 0.2 ? "#116655" : "#fce6b9"}
          stroke="#1a3038"
          strokeWidth="3"
        />
        {p < arrive && (
          <text
            x="0"
            y="-23"
            fontSize="32"
            fontFamily="sans-serif"
            fontWeight="900"
            textAnchor="middle"
            fill="#952923"
          >
            ADS
          </text>
        )}
      </g>
      {p > arrive - 0.113 && (
        <g
          className="intercept"
          transform={`translate(${sx} ${sy}) scale(${ease(fly * 4) * (1 + 0.38 * Math.sin(Math.PI * hit))}) rotate(${-30 + fly * 30})`}
        >
          <circle r={34 + 18 * hit} fill="url(#lantern-light)" />
          <path
            d="M0-26L23-17Q25 14 0 29Q-25 14-23-17Z"
            stroke="#fff5d8"
            strokeWidth="4"
            fill="#096652"
          />
          <path
            d="M-10 0l7 7L12-9"
            fill="none"
            stroke="#fff"
            strokeLinejoin="round"
            strokeWidth="6"
            strokeLinecap="round"
          />
        </g>
      )}
    </g>
  );
}
export default function Landscape({
  mode,
  stage,
  entry,
  exit,
  flight,
  p,
  children,
}) {
  const piers = columns[mode];
  const work = stage === 1 && p < 1;
  return (
    <div className={`crossing phase-${stage}`} data-building={work}>
      <svg
        className="scene"
        aria-hidden="true"
        viewBox="0 0 900 300"
        preserveAspectRatio="none"
      >
        <Valley />
        <Light stage={stage} p={p} />
        <Birds t={stage === 0 ? 0 : stage === 1 ? p * 0.5 : 0.5 + p * 0.5} />
        <Crossing piers={piers} stage={stage} p={p} />
        {stage === 2 && (
          <>
            <FilterBoat pair={mode === "two"} p={p} />
            <FilterBoat pair={mode === "two"} p={p} second />
          </>
        )}
        <Banks />
        {children}
        {stage === 2 ? (
          <Walker p={p} />
        ) : (
          <image
            href={work ? build : stage === 1 ? celebrate : map}
            x="0"
            y="27"
            width="134"
            height="157"
            transform={
              work
                ? `rotate(${Math.sin(p * 20 * Math.PI) * 3} 62 174)`
                : undefined
            }
          />
        )}
      </svg>

      {piers.map((x, i) => {
        const isEntry = mode === "two" && i === 0;
        return (
          <span
            key={x}
            className="site-pin"
            aria-hidden="true"
            style={{ left: x / 9 + "%" }}
          >
            <i />
            {(isEntry ? entry : exit) === "Other location"
              ? mode === "single"
                ? "Your server"
                : isEntry
                  ? "Entry server"
                  : "Exit server"
              : isEntry
                ? entry
                : exit}
          </span>
        );
      })}
      {flight && (
        <svg
          className="letter"
          key={flight}
          aria-hidden="true"
          viewBox="0 0 48 36"
          strokeWidth="2.5"
          stroke="#131e29"
          strokeLinejoin="round"
        >
          <path d="M2 10L46 2 28 34 17 21 6 29l5-12Z" fill="#fff8de" />
          <path d="M6 29L16 18 46 2 11 17Z" fill="#dfba88" />
        </svg>
      )}
    </div>
  );
}
