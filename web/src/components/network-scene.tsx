"use client";
import { useEffect, useId, useRef, useState } from "react";
import { useLanguage, useMessages } from "@/i18n/client";
import { Icon } from "./icons";
import styles from "./route-guide.module.css";
import studio from "./workspace-studio.module.css";
import { WorkspaceIcon } from "./workspace-icons";

export type RouteMode = "single" | "two";

const activities = ["message", "call", "book", "video"] as const;
type MapPoint = "device" | "entry" | "exit" | "filter" | "internet";
type MapSlot = MapPoint | "single";

// Artwork uses the centres of the equal grid tracks. Labels are HTML and can
// wrap or grow without changing the route or scaling the type.
function RouteLines({ compact }: { compact: boolean }) {
  return (
    <svg
      className={compact ? styles.compactLines : styles.wideLines}
      viewBox="0 0 100 100"
      preserveAspectRatio="none"
      focusable="false"
      aria-hidden="true"
    >
      <path
        className={styles.direct}
        data-leg="direct"
        d={compact ? "M25 16.667V50" : "M12.5 75H50"}
      />
      <path
        className={styles.intended}
        data-leg="intended"
        d={compact ? "M25 50V83.333" : "M50 75H87.5"}
      />
      <path
        className={styles.vpn}
        data-leg="vpn"
        d={
          compact
            ? "M25 16.667H72Q75 16.667 75 19.667V80.333Q75 83.333 72 83.333H25"
            : "M12.5 75V29Q12.5 25 14.5 25H85.5Q87.5 25 87.5 29V75"
        }
      />
    </svg>
  );
}

function DiagramNode({ x, y, name, label }: {
  x: number; y: number; name: Parameters<typeof WorkspaceIcon>[0]["name"]; label: string;
}) {
  return <span className={studio.node} style={{ left: x + "%", top: y + "%" }}>
    <WorkspaceIcon name={name} />{label}
  </span>;
}

export function CompactNetworkScene({ mode }: { mode: RouteMode }) {
  const { studio: { diagram } } = useMessages("manage");
  return <span className={studio.diagram} dir="ltr" aria-hidden="true">
    <svg className={studio.lines} viewBox="0 0 100 100" preserveAspectRatio="none">
      <path d="M13 77V29Q13 25 17 25H83Q87 25 87 29V77" />
      <path d="M13 77H50" stroke="#737780" strokeWidth="1.7" />
      <path d="M50 77H87" stroke="#737780" strokeWidth="1.7" strokeDasharray="2 2" />
    </svg>
    {mode === "two" ? <>
      <DiagramNode x={32} y={25} name="Server" label={diagram.entry} />
      <span className={studio.arrow}>→</span>
      <DiagramNode x={69} y={25} name="Server" label={diagram.exit} />
    </> : <DiagramNode x={50} y={25} name="Server" label={diagram.vps} />}
    <DiagramNode x={13} y={77} name="Smartphone" label={diagram.device} />
    <DiagramNode x={50} y={77} name="Ban" label={diagram.direct} />
    <DiagramNode x={87} y={77} name="Globe" label={diagram.internet} />
  </span>;
}

export function CompactManagementScene() {
  const { hosted: { manageDiagram: copy } } = useMessages("manage");
  return <span className={studio.diagram} dir="ltr" aria-hidden="true">
    <svg className={studio.lines} viewBox="0 0 100 100" preserveAspectRatio="none">
      <path d="M50 26V52 M15 77V57Q15 52 19 52H81Q85 52 85 57V77" />
      <path d="M50 52V77" />
    </svg>
    <DiagramNode x={50} y={25} name="Server" label={copy.vpn} />
    <DiagramNode x={15} y={77} name="Shield" label={copy.protocols} />
    <DiagramNode x={50} y={77} name="Users" label={copy.users} />
    <DiagramNode x={85} y={77} name="Download" label={copy.profiles} />
  </span>;
}

export function NetworkScene({ mode, summary = false }: { mode: RouteMode; summary?: boolean }) {
  const { diagram } = useMessages("route");
  const { tag, dir } = useLanguage("route");
  const two = mode === "two";

  const [selected, setSelected] = useState<MapPoint | null>(null);
  const opener = useRef<HTMLButtonElement | null>(null);
  const popup = useRef<HTMLDialogElement>(null);
  const dialogId = useId();
  const titleId = useId();
  const descriptionId = useId();
  const titles = {
    device: diagram.device,
    entry: diagram.entry,
    single: diagram.server,
    exit: diagram.exit,
    filter: diagram.provider,
    internet: diagram.internet,
  };
  const point = selected ?? "device";
  const detail = point === "entry" && !two ? "single" : point;
  useEffect(() => {
    if (selected && !popup.current?.open) popup.current?.showModal();
  }, [selected]);
  function explore(point: MapPoint, trigger: HTMLButtonElement) {
    opener.current = trigger;
    setSelected(point);
  }
  function restoreFocus() {
    setSelected(null);
    opener.current?.focus({ preventScroll: true });
  }
  // Both server layouts contribute their intrinsic text heights to the same
  // grid. The unused slots only measure text; they have no accessible controls.
  function node(
    slot: MapSlot,
    icon: string,
    subtitle?: string,
    visible = true,
  ) {
    const id = slot === "single" ? "entry" : slot;
    const noteId = dialogId + "-" + slot;
    const content = (
      <>
        <Icon name={icon} className={styles.glyph} />
        <span className={styles.name}>{titles[slot]}</span>
        {subtitle && (
          <span className={styles.note} id={visible ? noteId : undefined}>
            {subtitle}
          </span>
        )}
        {id === "internet" && (
          <span className={styles.activitySymbols} aria-hidden="true">
            {activities.map((activity) => (
              <Icon key={activity} name={activity} />
            ))}
          </span>
        )}
      </>
    );
    if (!visible) {
      return (
        <span
          data-slot={slot}
          className={styles.node}
          dir={dir}
          aria-hidden="true"
        >
          {content}
        </span>
      );
    }
    return (
      <button
        type="button"
        className={styles.node}
        data-slot={slot}
        data-point={id}
        dir={dir}
        aria-label={titles[slot]}
        aria-describedby={subtitle ? noteId : undefined}
        aria-haspopup="dialog"
        aria-controls={dialogId}
        onClick={(event) => explore(id, event.currentTarget)}
      >
        {content}
      </button>
    );
  }
  return (
    <figure
      className={`network-flow flow-selected mode-${mode}`}
      aria-label={diagram.title[mode]}
      lang={tag}
      dir={dir}
    >
      <div className={`${styles.map}${summary ? " " + styles.summaryMap : ""}`} data-mode={mode} dir="ltr">
        <RouteLines compact={false} />
        <RouteLines compact />
        <i className={styles.firstArrow} aria-hidden="true" />
        {two && <i className={styles.bridgeArrow} aria-hidden="true" />}
        <i className={styles.lastArrow} aria-hidden="true" />
        {node("device", "phone", diagram.deviceKinds)}
        {node("single", "server", diagram.gateway, !two)}
        {node("entry", "server", diagram.domestic, two)}
        {node("exit", "server", diagram.abroad, two)}
        {node("internet", "globe")}
        {node("filter", "stop", diagram.providerAction)}
      </div>
      <ol className="sr-only" aria-label={diagram.order}>
        <li>{diagram.deviceDescription}</li>
        <li>{two ? diagram.twoEntry : diagram.singleEntry}</li>
        {two && <li>{diagram.twoExit}</li>}
        <li>{diagram.destination}</li>
      </ol>
      <figcaption className="route-caption">
        <span>{diagram.explore}</span>
        <span className="diagram-key" aria-hidden="true">
          <span className="key-vpn">{diagram.vpnKey}</span>
          <span className="key-direct">{diagram.directKey}</span>
        </span>
      </figcaption>
      <dialog
        ref={popup}
        id={dialogId}
        className={styles.pointDialog}
        aria-labelledby={titleId}
        aria-describedby={descriptionId}
        onClose={restoreFocus}
        onClick={(event) => {
          if (event.target === event.currentTarget) event.currentTarget.close();
        }}
      >
        <div className={styles.pointCard}>
          <div className={styles.pointHeading}>
            <h3 id={titleId}>{titles[detail]}</h3>
            <button
              type="button"
              className={styles.close}
              onClick={() => popup.current?.close()}
            >
              {diagram.close}
            </button>
          </div>
          <p id={descriptionId}>{diagram.details[detail]}</p>
          {selected === "internet" && (
            <ul className={styles.activities}>
              {activities.map((activity) => (
                <li key={activity}>
                  <Icon name={activity} />
                  {diagram.activities[activity]}
                </li>
              ))}
            </ul>
          )}
        </div>
      </dialog>
    </figure>
  );
}
