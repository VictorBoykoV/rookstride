"use client";
import Link from "next/link";
import {
  useRef,
  useState,
  useSyncExternalStore,
  type KeyboardEvent,
} from "react";
import type { site } from "@/i18n/en/site";
import { Icon } from "./icons";
import styles from "./home-atlas.module.css";

const methods = ["web", "android", "mcp"] as const;
const icons = { web: "browser", android: "phone", mcp: "agent" };
const compactLayout = "(max-width: 570px)";
const horizontal = () => window.matchMedia(compactLayout).matches;
function subscribe(callback: () => void) {
  const media = window.matchMedia(compactLayout);
  media.addEventListener("change", callback);
  return () => media.removeEventListener("change", callback);
}

type SetupCopy = Pick<
  typeof site.home,
  "methods" | "demo" | "assistantGuide" | "example"
>;
export function HomeSetupOptions({
  workspace,
  copy,
}: {
  workspace: string;
  copy: SetupCopy;
}) {
  const [selected, select] = useState(0);
  const tabs = useRef<Array<HTMLButtonElement | null>>([]);
  const row = useSyncExternalStore(subscribe, horizontal, () => false);
  const destinations = { web: workspace, android: "/downloads", mcp: "/mcp" };
  function navigate(event: KeyboardEvent, index: number) {
    let next = index;
    if (event.key === (row ? "ArrowRight" : "ArrowDown"))
      next = (index + 1) % methods.length;
    else if (event.key === (row ? "ArrowLeft" : "ArrowUp"))
      next = (index + methods.length - 1) % methods.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = methods.length - 1;
    else return;
    event.preventDefault();
    select(next);
    tabs.current[next]?.focus();
  }
  return (
    <div className={styles.tools}>
      <div
        className={styles.tabs}
        role="tablist"
        aria-labelledby="setup-options-title"
        aria-orientation={row ? "horizontal" : "vertical"}
      >
        {methods.map((method, index) => (
          <button
            type="button"
            role="tab"
            key={method}
            ref={(node) => {
              tabs.current[index] = node;
            }}
            id={`method-${method}`}
            aria-controls={`panel-${method}`}
            aria-selected={selected === index}
            tabIndex={selected === index ? 0 : -1}
            onClick={() => select(index)}
            onKeyDown={(event) => navigate(event, index)}
          >
            <Icon name={icons[method]} />
            {copy.methods[method].label}
            <Icon name="arrow" />
          </button>
        ))}
      </div>
      <div className={styles.panels}>
        {methods.map((method, index) => (
          <section
            key={method}
            role="tabpanel"
            id={`panel-${method}`}
            aria-labelledby={`method-${method}`}
            hidden={selected !== index}
          >
            <h3>{copy.methods[method].title}</h3>
            <p>{copy.methods[method].body}</p>
            <div className={styles.actions}>
              <Link className={styles.primary} href={destinations[method]}>
                {copy.methods[method].action}
                <Icon name="arrow" />
              </Link>
              {method === "web" && (
                <Link href="/manage#practice">{copy.demo}</Link>
              )}
              {method === "mcp" && (
                <>
                  <Link href="/docs/assistant">{copy.assistantGuide}</Link>
                  <Link href="/agents">{copy.example}</Link>
                </>
              )}
            </div>
          </section>
        ))}
      </div>
    </div>
  );
}
