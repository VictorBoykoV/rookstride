import { useEffect, useRef, useState } from "react";

// The timeline illustrates a fictional route. Changing the setup cancels
// the previous scene. Pausing never consumes elapsed time in the background.
const signalMs = 1580;
const walkMs = 7500;

export function useJourney(suspended) {
  const [query] = useState(() =>
    typeof window === "undefined"
      ? null
      : window.matchMedia("(prefers-reduced-motion: reduce)"),
  );
  const [reduced, setReduced] = useState(false);
  const [stage, set] = useState(0),
    [p, seek] = useState(0),
    [paused, hold] = useState(false);
  const elapsed = useRef(0);
  const active = stage > 0 && p < 1;
  function start(n) {
    elapsed.current = 0;
    hold(false);
    set(n);
    seek(n && query.matches ? 1 : 0);
  }
  function skip() {
    seek(1);
    hold(false);
  }
  useEffect(() => {
    function change() {
      setReduced(query.matches);
      if (query.matches && stage) skip();
    }
    change();
    query.addEventListener("change", change);
    return () => query.removeEventListener("change", change);
  }, [query, stage]);
  useEffect(() => {
    if (!active || paused || reduced || suspended) return;
    let previous, frame;
    const tick = (now) => {
      if (previous) elapsed.current += Math.min(100, now - previous);
      previous = now;
      const t = Math.min(
        1,
        elapsed.current / (stage === 1 ? 7920 : signalMs + walkMs),
      );
      seek(t);
      if (t < 1) frame = requestAnimationFrame(tick);
    };
    frame = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(frame);
  }, [active, paused, reduced, stage, suspended]);
  // One clock for the gate and walk. Stopping the clock also stops
  // traffic, Rook and both ad boats. No extra step to start the walk.
  const deviceMs = p * (signalMs + walkMs);
  return {
    stage,
    signal: stage === 2 ? Math.min(deviceMs / signalMs, 1) : 0,
    p: stage === 2 ? Math.max(0, (deviceMs - signalMs) / walkMs) : p,
    paused,
    reduced,
    active,
    start,
    skip,
    pause: () => hold(!paused),
  };
}

export function MotionKeys({ journey }) {
  const { stage, active, reduced, paused, pause, skip } = journey;
  if (!active || reduced) return null;
  const name = stage === 1 ? "build" : "walk";
  return (
    <div className="motion-keys">
      <button
        onClick={pause}
        aria-label={(paused ? "Resume " : "Pause ") + name}
      >
        <svg
          aria-hidden="true"
          width="15"
          height="15"
          viewBox="0 0 16 16"
          fill="currentColor"
        >
          <path
            d={paused ? "M3 1L15 8L3 15Z" : "M3 2H6V14H3ZM10 2H13V14H10Z"}
          />
        </svg>
        {paused ? "Resume" : "Pause"}
      </button>
      <button onClick={skip} aria-label={"Skip " + name}>
        Skip
      </button>
    </div>
  );
}
