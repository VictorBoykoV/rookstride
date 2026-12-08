"use client";
import { useState } from "react";
import { useLanguage, useMessages } from "@/i18n/client";
import { NetworkScene, type RouteMode } from "./network-scene";
import { RookCharacter } from "./rook-character";
import styles from "./site-guide.module.css";
import atlas from "./home-atlas.module.css";

const modes = ["single", "two"] as const;

export function RookJourney() {
  const { guide } = useMessages("route");
  const { tag, dir } = useLanguage("route");
  const [mode, setMode] = useState<RouteMode>("single");
  const [expanded, setExpanded] = useState(false);
  const stations = [
    guide.stops.device,
    ...(mode === "two"
      ? [guide.stops.entry, guide.stops.exit]
      : [guide.stops.server]),
    guide.stops.internet,
  ];

  return (
    <section
      className={`rook-journey ${atlas.routeCard}`}
      id="how-it-works"
      aria-labelledby="route-guide-title"
      lang={tag}
      dir={dir}
    >
      <div className={atlas.routeHeader} data-expanded={expanded}>
        {expanded ? (
          <div className={atlas.routeIntro}>
            <span className={styles.mapRook}>
              <RookCharacter action="look" />
            </span>
            <div>
              <h2 id="route-guide-title">{guide.title}</h2>
              <p aria-live="polite">{guide.intro[mode]}</p>
            </div>
          </div>
        ) : (
          <h2 id="route-guide-title">{guide.routeTitle}</h2>
        )}
        <fieldset className={atlas.routeSwitch}>
          <legend className="sr-only">{guide.pickRoute}</legend>
          {modes.map((value) => (
            <button
              type="button"
              key={value}
              aria-pressed={mode === value}
              onClick={() => setMode(value)}
            >
              {guide.modes[value].name}
              {expanded && <small>{guide.modes[value].servers}</small>}
            </button>
          ))}
        </fieldset>
      </div>
      <div
        id="route-guide-map"
        className={atlas.routeView}
        data-expanded={expanded}
      >
        <ol role="list" className={atlas.miniStops} aria-live="polite">
          {stations.map((station, index) => (
            <li key={station}>
              {index > 0 && <span aria-hidden="true">→</span>}
              {station}
            </li>
          ))}
        </ol>
        <div className={atlas.routeMap}>
          <NetworkScene mode={mode} summary={!expanded} />
        </div>
      </div>
      <div className={atlas.routeFoot}>
        {!expanded && <p>{guide.routeBenefit}</p>}
        <button
          type="button"
          aria-controls="route-guide-map"
          aria-expanded={expanded}
          onClick={() => setExpanded(!expanded)}
        >
          {expanded ? guide.collapse : guide.expand}
        </button>
      </div>
    </section>
  );
}
