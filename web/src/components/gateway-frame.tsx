"use client";

import { useMessages } from "@/i18n/client";
import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useRef, useState, useId, useSyncExternalStore, type ReactNode } from "react";

import { WorkspaceGuideSlot } from "./workspace-guide-slot";
import { WorkspaceIcon } from "./workspace-icons";
import styles from "./workspace-studio.module.css";

function watchLocation(notify: () => void) {
  window.addEventListener("hashchange", notify);
  window.addEventListener("popstate", notify);
  return () => {
    window.removeEventListener("hashchange", notify);
    window.removeEventListener("popstate", notify);
  };
}

const readHash = () => window.location.hash;
const serverHash = () => null;

export function useWorkspaceMode(personal = true) {
  const path = usePathname();
  const hash = useSyncExternalStore(watchLocation, readHash, serverHash);
  if (!personal) return "practice";
  if (path === "/manage/server") return "server";
  if (path === "/manage/pair") return "pair";
  if (hash === null) return null;
  return hash === "#practice" ? "practice" : "server";
}

export function focusWorkspaceStep(heading: HTMLElement | null | undefined) {
  if (!heading) return;
  const panel = heading.closest<HTMLElement>(".gateway-panel");
  if (panel && getComputedStyle(panel).overflowY === "auto") {
    panel.scrollTop = 0;
    heading.focus({ preventScroll: true });
  } else {
    heading.focus();
  }
}

export function showWorkspaceDetails(heading: HTMLElement | null) {
  if (!heading) return;
  heading.focus({ preventScroll: true });
  heading.scrollIntoView({ block: "start" });
}

export function GatewayFrame({
  children,
  personal,
  hosted = false,
  navigation,
}: {
  children: ReactNode;
  personal: boolean;
  hosted?: boolean;
  navigation?: { top: ReactNode; library: ReactNode; key: string; practice: boolean; landing: boolean };
}) {
  const copy = useMessages("manage");
  const text = copy.frame;
  const railId = useId();
  const [guideSlot, setGuideSlot] = useState<HTMLDivElement | null>(null);
  const [menu, setMenu] = useState(false);
  const path = usePathname();
  const mode = useWorkspaceMode(personal);
  const panel = useRef<HTMLDivElement>(null);
  const previousMode = useRef(mode);

  useEffect(() => {
    if (previousMode.current && mode && mode !== previousMode.current) {
      if (panel.current) {
        panel.current.scrollTop = 0;
        panel.current.focus({ preventScroll: true });
      }
    }
    previousMode.current = mode;
  }, [mode]);

  useEffect(() => {
    setMenu(false);
    if (panel.current) panel.current.scrollTop = 0;
  }, [navigation?.key]);

  if (personal && mode === "practice") return <>{children}</>;

  return (
    <main className="gateway-app" id={navigation?.practice ? "practice" : undefined}>
      <div data-landing={navigation?.landing || undefined} className={navigation ? `gateway-frame ${styles.frame}` : "gateway-frame"}>
        <header className="gateway-toolbar">
          <div className="gateway-title">
            <img src={navigation ? "/brand/rook.svg" : "/brand/rook-map.svg"} width="36" height="40" alt="" />
            <h1>{navigation ? "Rookstride" : personal || hosted ? text.title : text.practice}</h1>
          </div>
          {navigation?.practice && <span className={styles.demoMobile}>{copy.studio.demo}</span>}
          {navigation && <>
            <span className={styles.context}><WorkspaceIcon name="PanelsTopLeft" />{navigation.practice ? text.practice : text.title}</span>
            <button type="button" className={styles.menu} aria-expanded={menu} aria-controls={railId}
              onClick={() => setMenu(!menu)}><WorkspaceIcon name="PanelLeft" />{copy.studio.menu}</button>
          </>}
          {personal && (
            <nav className="gateway-modes" aria-label={text.mode}>
              <Link
                href="/manage/server"
                scroll={false}
                aria-current={mode === "server" ? "page" : undefined}
                onNavigate={
                  mode === "server"
                    ? (event) => event.preventDefault()
                    : undefined
                }
              >
                {text.server}
              </Link>
              <Link
                href="/manage/pair"
                scroll={false}
                aria-current={mode === "pair" ? "page" : undefined}
              >
                {copy.pair.navigation}
              </Link>
              {path === "/manage" ? (
                <a
                  href="#practice"
                  aria-current={mode === "practice" ? "page" : undefined}
                >
                  {text.practice}
                </a>
              ) : (
                <Link href="/manage#practice" scroll={false}>
                  {text.practice}
                </Link>
              )}
            </nav>
          )}
        </header>
        <div
          className="gateway-panel"
          ref={panel}
          tabIndex={0}
          role="region"
          aria-label={text.panel}
        >
          {navigation ? <div className={styles.shell}>
            <aside id={railId} className={styles.rail} data-workspace-rail="" data-open={menu || undefined}
              aria-label={copy.studio.navigation} onClick={(event) => {
                if (event.target instanceof Element && event.target.closest("button:not(:disabled)")) setMenu(false);
              }}>
              {navigation.top}
              <div className={styles.progress} ref={setGuideSlot} />
              {navigation.library}
              <img className={styles.rook} src="/brand/rook-map.svg" alt="" width="78" height="84" />
            </aside>
            <div className={styles.body}><WorkspaceGuideSlot.Provider value={guideSlot}>{children}</WorkspaceGuideSlot.Provider></div>
          </div> : children}
        </div>
      </div>
    </main>
  );
}
