import { useState, useRef } from "react";
import {
  singleVpnCatalog,
  pairEntryPorts,
  pairExitPorts,
} from "@/lib/gateway-input.mjs";
import { Icon, Choices } from "./ui";
import CrossingScene from "./connection";
import Profiles, { people } from "./profiles";
import { MotionKeys, useJourney } from "./journey";

const labels = {
  awg: "AmneziaWG 3.1",
  xray: "VLESS · TCP",
  xhttp: "VLESS · XHTTP",
  outline: "Outline",
  shadowsocks: "Shadowsocks",
  naive: "NaïveProxy",
  trusttunnel: "TrustTunnel",
};
const title = (id) => labels[id] || singleVpnCatalog[id].name;
function Method({ label, keys, value, onChange }) {
  return (
    <label className="choose-method">
      <span>{label}</span>
      <select
        aria-label={label}
        value={value}
        onChange={(e) => onChange(e.target.value)}
      >
        {Object.keys(keys).map((id) => (
          <option key={id} value={id}>
            {title(id)}
          </option>
        ))}
      </select>
    </label>
  );
}
const cities = [
  "Helsinki",
  "Berlin",
  "Oslo",
  "Tokyo",
  "Beijing",
  "New York City",
  "Los Angeles",
  "Moscow",
  "Other location",
];
function Location({ role, value, other, change }) {
  return (
    <label className="choose-method city">
      <span>{role} location</span>
      <select
        aria-label={role + " location"}
        value={value}
        onChange={(event) => change(event.target.value)}
      >
        {cities
          .filter((city) => city === "Other location" || city !== other)
          .map((city) => (
            <option key={city}>{city}</option>
          ))}
      </select>
    </label>
  );
}
export default function Example({
  mode,
  setMode,
  entry,
  exit,
  setEntry,
  setExit,
}) {
  const [flight, fly] = useState("");
  const [selected, select] = useState(null);
  const journey = useJourney(Boolean(selected));
  const { stage, start, p, active: playing } = journey;
  const [first, setFirst] = useState("ikev2"),
    [single, setSingle] = useState("awg"),
    [outgoing, setOutgoing] = useState("awg");
  const [active, share] = useState([]),
    [update, note] = useState("");
  const view = useRef(null);
  const pair = mode === "two",
    name = pair ? "Double VPN" : "Single VPN";
  const last = pair ? outgoing : single;
  const destination =
    exit === "Other location"
      ? pair
        ? "your exit server"
        : "your server"
      : exit;
  const via = pair ? entry + " → " + exit : exit;
  const outcome =
    exit === "Other location"
      ? pair
        ? "Sites see your exit server’s IP"
        : "Sites see your server’s IP"
      : "Sites see the " + exit + " server’s IP";
  const installing = stage === 1 && playing;
  const step = p < 0.3 ? 0 : p < 0.76 ? 1 : 2;
  const caption = (
    pair
      ? [
          "Preparing both servers",
          "Installing both protocols",
          "Checking the exit route and DNS",
        ]
      : [
          "Preparing " + destination,
          "Installing " + title(last),
          "Checking the VPN",
        ]
  )[step];
  const announce = installing
    ? caption
    : stage === 0
      ? name + " in this example. " + via
      : stage === 1
        ? name + " installed. Connect your sample device."
        : "Sample device connected. " + outcome + ".";
  function reset() {
    select(null);
    start(0);
    share([]);
    note("");
    fly("");
  }
  function choose(next) {
    if (mode !== next) {
      reset();
      setMode(next);
    }
  }
  function toggle(id) {
    const p = people.find((item) => item.id === id);
    const remove = active.includes(id);
    fly(remove ? "" : id);
    requestAnimationFrame(() => {
      const control = view.current?.querySelector(
        '[aria-label="' +
          (remove ? "Give access to " : "Revoke ") +
          p.name +
          '"]',
      );
      control?.focus({ preventScroll: true });
    });
    share(remove ? active.filter((v) => v !== id) : [...active, id]);
    note(
      remove
        ? `Access removed for ${p.name}. Your device stays connected.`
        : id === "laptop"
          ? "The laptop now has its own profile. Your device stays connected."
          : `${p.name} has a separate profile. Your own stays private.`,
    );
  }
  function edit() {
    reset();
    requestAnimationFrame(() =>
      view.current?.querySelector("select")?.focus({ preventScroll: true }),
    );
  }
  function next() {
    start(stage + 1);
    requestAnimationFrame(() => {
      view.current?.focus({ preventScroll: true });
    });
  }
  return (
    <section
      className="workbench"
      aria-label="Try VPN setup on sample servers"
      data-running={playing && !journey.paused && !selected}
      data-stage={stage}
    >
      <div className="headbar">
        <div className="caption">
          <strong>Try VPN setup</strong>
        </div>
        <Choices
          label="Sample route"
          value={mode}
          set={choose}
          items={[
            ["single", "Single VPN"],
            ["two", "Double VPN"],
          ]}
        />
      </div>
      <CrossingScene
        {...{ mode, entry, exit, stage, flight, p }}
        signal={journey.signal}
      />
      <div className="sr-only" aria-live="polite">
        {announce}
      </div>
      <div className="desk" ref={view} tabIndex={-1}>
        {/* Stack the views in one grid cell. Inert panels reserve the
          intrinsic height for the chosen route, including enlarged type. */}
        <div className="mode-panel" inert={stage !== 0}>
          <div className={pair ? "both fields" : "one fields"}>
            {pair && (
              <Location
                role="Entry"
                value={entry}
                other={exit}
                change={setEntry}
              />
            )}
            {pair && (
              <Method
                label="Entry protocol"
                keys={pairEntryPorts}
                value={first}
                onChange={setFirst}
              />
            )}
            <Location
              role={pair ? "Exit" : "Server"}
              value={exit}
              other={pair ? entry : null}
              change={setExit}
            />
            <Method
              label={pair ? "Exit protocol" : "VPN protocol"}
              keys={pair ? pairExitPorts : singleVpnCatalog}
              value={last}
              onChange={pair ? setOutgoing : setSingle}
            />
          </div>

          <div className="nextrow">
            <div className="caption-step">
              <span className="rail" aria-hidden="true">
                <i />
                <i />
                <i />
              </span>
              {pair ? "2 sample servers" : "1 sample server"}
            </div>
            <button className="btn dark act install" onClick={next}>
              Install {name}
              <Icon name="arrow" />
            </button>
          </div>
        </div>
        <div className="mode-panel" inert={stage !== 1}>
          <div className="summary">
            <div className="story-title">
              <strong>
                <Icon name={installing ? "tools" : "check"} />
                {installing ? caption : name + " installed"}
              </strong>
            </div>
            <div className={pair ? "route-note legs" : "route-note"}>
              {pair && (
                <span>
                  <b>Entry</b>
                  {entry} via {title(first)}
                </span>
              )}
              <span>
                {pair && <b>Exit</b>}
                {exit} via {title(last)}
              </span>
            </div>
            {installing ? (
              <div className="build-steps">
                <span>Step {step + 1} of 3</span>
                <div aria-hidden="true">
                  <i style={{ transform: `scaleX(${p})` }} />
                </div>
              </div>
            ) : null}
          </div>
          <div className="nextrow">
            <Restart reset={edit} />
            {installing ? (
              <MotionKeys journey={journey} />
            ) : (
              <button className="btn dark act connect" onClick={next}>
                <span>
                  <small aria-hidden="true">Next step</small>Connect device
                </span>
                <Icon name="arrow" />
              </button>
            )}
          </div>
        </div>
        <div className="mode-panel" inert={stage !== 2}>
          <div className="summary">
            <div className="story-title">
              <strong>
                <Icon name="check" />
                Device connected
              </strong>
              <Restart reset={edit} />
            </div>
            <div className="route-note">{outcome}</div>
            {!pair && (
              <div className="route-note">
                {exit} via {title(last)}
              </div>
            )}
            {pair && (
              <div className="route-note legs">
                <span>
                  <b>Entry</b>
                  {entry} via {title(first)}
                </span>
                <span>
                  <b>Exit</b>
                  {exit} via {title(last)}
                </span>
              </div>
            )}
          </div>
          <div className="connection-progress">
            <div className="nextrow">
              <div className="filter-status" role="status">
                <Icon name="shield" />
                {p < 0.335
                  ? "AdGuard Home is on"
                  : p < 0.68
                    ? "1 ad blocked"
                    : "2 ads blocked"}
              </div>
              {stage === 2 && <MotionKeys journey={journey} />}
            </div>
            {/* Keep room for the longest status and controls when text wraps. */}
            {stage === 2 && !journey.reduced && (
              <div className="nextrow reserve" aria-hidden="true" inert>
                <div className="filter-status">
                  <Icon name="shield" />
                  AdGuard Home is on
                </div>
                <MotionKeys
                  journey={{ ...journey, active: true, paused: true }}
                />
              </div>
            )}
          </div>
        </div>
        {stage === 2 && (
          <Profiles
            {...{ active, toggle, update, selected, select }}
            setup={{ pair, entry, exit, first, last }}
          />
        )}
      </div>
    </section>
  );
}
function Restart({ reset }) {
  return (
    <button className="restart" onClick={reset}>
      <Icon name="refresh" />
      Start over
    </button>
  );
}
