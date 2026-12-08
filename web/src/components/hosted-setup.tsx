"use client";

import { useCallback, useEffect, useRef, useState, type FormEvent } from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { openHostedBrowser, queueCommand, savedReceipt, savedWorkspace, type OperationReceipt, type QueueState } from "@/lib/hosted-admission-client";
import { createPracticeGateway, createPracticePair, practicePairServers } from "@/lib/practice-gateway";
import { readServerRecord } from "@/lib/gateway-input.mjs";
import type { RenewedPassword } from "./ssh-password-renewal";
import { updateSavedSshPassword, mergeOwnerWorkspace, ownerSetupLimit, type OwnerSetup } from "@/lib/browser-record-file";
import { bundleLimit, bundleProfileKey, type BundleProfile } from "@/lib/connection-bundle";
import { AdminSignIn } from "./admin-sign-in";
import { focusWorkspaceStep, GatewayFrame } from "./gateway-frame";
import { Icon } from "./icons";
import { CompactManagementScene, CompactNetworkScene } from "./network-scene";
import { OperationCapacity } from "./operation-capacity";
import { ConnectionBundleDraft, OwnerWorkspace } from "./owner-workspace";
import { PairInspection } from "./pair-inspection";
import { RookCharacter, RookWaiting } from "./rook-character";
import type { DetectedPair } from "./server-connection-fields";
import { ServerSetup } from "./server-setup";
import { QueueDetails, SavedOperationStatus } from "./worker-queue";
import styles from "./server-setup.module.css";
import studioStyles from "./workspace-studio.module.css";
import { WorkspaceIcon } from "./workspace-icons";
import { AssistantSignInHint } from "./assistant-sign-in";
import { WorkspaceAccessOptions } from "./workspace-access-options";

function SetupRoute({ pair = false }: { pair?: boolean }) {
  const { hosted: copy } = useMessages("manage");
  const nodes = [
    { icon: "phone", label: copy.routeDevice },
    ...(pair
      ? [
          { icon: "server", label: copy.routeEntry },
          { icon: "server", label: copy.routeExit },
        ]
      : [{ icon: "server", label: copy.routeServer }]),
    { icon: "globe", label: copy.routeInternet },
  ];
  return (
    <span aria-hidden="true" className={styles.setupRoute}>
      {nodes.map(({ icon, label }, index) => (
        <span className={styles.setupRouteStep} key={label}>
          {index > 0 && <Icon name="arrow" className={styles.setupRouteArrow} />}
          <span className={styles.setupRouteNode}>
            <span className={styles.setupRouteIcon}><Icon name={icon} /></span>
            {label}
          </span>
        </span>
      ))}
    </span>
  );
}

function WorkspaceReadiness({ state }: { state: QueueState }) {
  const { hosted: { readiness: copy }, queue } = useMessages("manage");
  const { available, limit, running, reconciling } = state;
  const ready = available !== undefined && available > 0;
  const used = available === undefined ? running : limit - available;
  const summary = available === 0 ? copy.wait : undefined;
  const capacity = available === undefined
    ? formatMessage(queue.capacity, { running: String(running), limit: String(limit) })
    : formatMessage(queue.freeCapacity, { available: String(available), limit: String(limit) });
  return (
    <div className={styles.workspaceCapacity} data-ready={ready ? "true" : undefined} role="status" aria-atomic="true">
      <div className={styles.capacitySummary}>
        <span className={styles.capacityIcon}><Icon name={ready ? "check" : "server"} /></span>
        <div>
          <strong>{ready ? copy.ready : available === 0 ? copy.full : copy.checking}</strong>
          {summary && <span>{summary}</span>}
          {Boolean(reconciling) && <span>{queue.reconciling}</span>}
        </div>
      </div>
      <div className={styles.capacityMeter}>
        {capacity}
        <OperationCapacity filled={used} limit={limit} />
      </div>
    </div>
  );
}

type SetupView = "single" | "pair" | "library" | "manage" | "delegated";

function admissionFrom(invite: string, response: Response) {
  const enabled = (name: string) => response.headers.get(`X-Rookstride-${name}`) === "1";
  return {
    invite,
    ubuntuReinstall: enabled("Ubuntu-Reinstall"),
    ecdsa: enabled("ECDSA"),
    pair: enabled("Pair"),
    pairRebuild: enabled("Pair-Rebuild"),
    pairExitChoices: enabled("Pair-Exit-Choices"),
    flexibleTargets: enabled("Flexible-Targets"),
    setupChoices: enabled("Setup-Choices"),
    allPairMethods: enabled("All-Pair-Methods"),
    discovery: enabled("Host-Key-Discovery"),
    assistant: enabled("Hosted-Assistant"),
    delegated: enabled("Delegated-Access"),
  };
}

export function HostedSetup({ beta = false, practice = false, connectGuide }: { beta?: boolean; practice?: boolean; connectGuide?: string }) {
  const { hosted: copy, studio, queue: queueCopy, delegatedAdministrator, ownerWorkspace, practice: sample, pair } = useMessages("manage");
  const [admission, setAdmission] = useState<ReturnType<typeof admissionFrom> | null>(() => practice
    ? { ...admissionFrom("", new Response()), pair: true, flexibleTargets: true, allPairMethods: true, ubuntuReinstall: true }
    : null);
  const [setup, setSetup] = useState<SetupView | null>(null);
  const [navigationLocked, setNavigationLocked] = useState(false);
  const leaveSession = useRef<((next: () => void) => void) | undefined>(undefined);
  const registerNavigation = useCallback((locked: boolean, leave?: (next: () => void) => void) => {
    leaveSession.current = leave;
    setNavigationLocked(locked);
  }, []);
  const [initialRecovery, setInitialRecovery] = useState(false);
  const [exampleOpened, setExampleOpened] = useState(false);
  const [sampleSingle] = useState(() => practice ? createPracticeGateway(Date.now, true) : undefined);
  const [samplePair] = useState(() => practice ? createPracticePair() : undefined);
  const [managing, setManaging] = useState(false);
  const [detectedPair, setDetectedPair] = useState<DetectedPair>();
  const [savedSetups, setSavedSetups] = useState<OwnerSetup[]>([]);
  const [setupChecks, setSetupChecks] = useState<Record<string, string>>({});
  const [openingSetup, setOpeningSetup] = useState<OwnerSetup>();
  const [pendingProtocolChanges, setPendingProtocolChanges] = useState<OwnerSetup[]>([]);
  const [fixedSetup, setFixedSetup] = useState<OwnerSetup>();
  const [savedNotice, setSavedNotice] = useState("");
  const [checkingLibrary, setCheckingLibrary] = useState(false);
  const [bundle, setBundle] = useState<BundleProfile[]>([]);
  const detectedPassword = useRef("");
  const [notice, setNotice] = useState("");
  const [busy, setBusy] = useState(beta);
  const [ready, setReady] = useState(false);
  const [lobby, setLobby] = useState<QueueState | null>(null);
  const [enteredWorkspace, setEnteredWorkspace] = useState(false);
  const [leftQueue, setLeftQueue] = useState(false);
  const [lobbyInterrupted, setLobbyInterrupted] = useState(false);
  const [resume, setResume] = useState<ReturnType<typeof savedWorkspace>>();
  const [receipt, setReceipt] = useState<OperationReceipt>();
  const [draftSettled, setDraftSettled] = useState(false);
  const [now, setNow] = useState(0);
  const inWorkspace = !beta || enteredWorkspace || Boolean(resume);
  const invitationField = useRef<HTMLInputElement>(null);
  const setupTitle = useRef<HTMLHeadingElement>(null);
  const lobbyTitle = useRef<HTMLHeadingElement>(null);
  const showWorkspaceChoices = beta || practice;
  const canChooseSetup = Boolean(showWorkspaceChoices || admission?.flexibleTargets || admission?.setupChoices || admission?.delegated);
  const canPair = Boolean(admission?.pair || admission?.flexibleTargets);
  const offered = lobby?.state === "offered";
  const waiting = lobby?.state === "waiting";
  const turnSeconds = lobby?.expiresAt ? Math.max(0, Math.ceil((lobby.expiresAt - now) / 1000)) : null;
  const draftExpiry = lobby?.state === "admitted" && !resume && !draftSettled ? lobby.expiresAt : undefined;
  const connectionStarted = useCallback(() => setDraftSettled(true), []);
  const updateLobby = useCallback((next: QueueState) => {
    setLobby(next);
    setLobbyInterrupted(false);
    setNow(Date.now());
    if (next.state === "admitted") setEnteredWorkspace(true);
  }, []);

  const openBeta = useCallback(async (signal?: AbortSignal) => {
    setBusy(true);
    setLeftQueue(false);
    setDraftSettled(false);
    setNotice(copy.betaOpening);
    setReceipt(savedReceipt());
    try {
      const response = await openHostedBrowser("", () => setNotice(copy.verifyingBrowser), signal);
      if (response.status !== 204 || response.headers.get("X-Rookstride-Queue") !== "1") {
        setNotice(response.status === 429 ? copy.browserBusy : copy.unavailable);
        return;
      }
      const saved = savedWorkspace();
      if (saved) {
        setResume(saved);
        setSetup(saved.mode);
      } else {
        setResume(undefined);
        updateLobby(await queueCommand("join", { signal }));
      }
      setNow(Date.now());
      setAdmission(admissionFrom("", response));
      setNotice("");
    } catch {
      if (!signal?.aborted) setNotice(copy.unavailable);
    } finally {
      if (!signal?.aborted) setBusy(false);
    }
  }, [copy, updateLobby]);

  useEffect(() => setReady(true), []);
  useEffect(() => {
    if (!beta) return;
    const controller = new AbortController();
    void openBeta(controller.signal);
    return () => controller.abort();
  }, [beta, openBeta]);
  useEffect(() => {
    if (inWorkspace && canChooseSetup && (!setup || setup === "library")) focusWorkspaceStep(setupTitle.current);
    if (offered) focusWorkspaceStep(lobbyTitle.current);
  }, [canChooseSetup, inWorkspace, offered, setup]);
  useEffect(() => {
    if (busy || leftQueue || resume || lobbyInterrupted || !lobby) return;
    const pollDelay = lobby.state === "admitted" ? 25_000
      : waiting || offered ? 1250 : 0;
    if (!pollDelay) return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function refreshLobby() {
      try {
        const next = await queueCommand("status", { signal: controller.signal });
        if (controller.signal.aborted) return;
        updateLobby(next);
        if (next.state === lobby?.state) timer = setTimeout(refreshLobby, pollDelay);
      } catch {
        if (!controller.signal.aborted) {
          setLobby(null);
          setLobbyInterrupted(true);
          setNotice(copy.unavailable);
        }
      }
    }
    timer = setTimeout(refreshLobby, pollDelay);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [busy, copy.unavailable, leftQueue, lobby?.state, lobbyInterrupted, offered, resume, updateLobby, waiting]);
  useEffect(() => {
    if (!draftExpiry) return;
    const warn = setTimeout(() => setNow(Date.now()), Math.max(0, draftExpiry - Date.now() - 30_000));
    const expire = setTimeout(() => setNow(Date.now()), Math.max(0, draftExpiry - Date.now()));
    return () => {
      clearTimeout(warn);
      clearTimeout(expire);
    };
  }, [draftExpiry]);

  async function lobbyAction(action: "accept" | "leave" | "join") {
    if (busy) return;
    setBusy(true);
    try {
      const next = await queueCommand(action);
      updateLobby(next);
      if (action === "leave") {
        setLeftQueue(true);
        setNotice(queueCopy.left);
      } else {
        setLeftQueue(false);
      }
    } catch {
      setLobby(null);
      setLobbyInterrupted(true);
      setNotice(copy.unavailable);
    } finally {
      setBusy(false);
    }
  }

  function choose(value: SetupView) {
    setInitialRecovery(false);
    setOpeningSetup(undefined);
    setManaging(value === "manage");
    setSetup(value);
  }

  const openDetectedPair = useCallback((pair: DetectedPair, password: string) => {
    detectedPassword.current = password;
    setDetectedPair(pair);
    setSetup("pair");
  }, []);

  const takeDetectedPassword = useCallback(() => {
    const value = detectedPassword.current;
    detectedPassword.current = "";
    return value;
  }, []);

  const returnTo = useCallback((next: "library" | "manage" | null, renew: boolean) => {
    setInitialRecovery(false);
    setResume(undefined);
    setDetectedPair(undefined);
    detectedPassword.current = "";
    setOpeningSetup(undefined);
    setFixedSetup(undefined);
    setManaging(next === "manage");
    setSetup(next);
    if (beta && renew) void openBeta();
  }, [beta, openBeta]);

  const returnToServer = beta && setup === "pair" && managing && !openingSetup;
  const backFromForm = useCallback(() => {
    returnTo(returnToServer ? "manage" : managing || fixedSetup ? "library" : null, false);
  }, [fixedSetup, managing, returnTo, returnToServer]);
  const closeSetup = useCallback(() => returnTo(showWorkspaceChoices || managing ? "library" : null, true), [showWorkspaceChoices, managing, returnTo]);
  const renewAfterRecovery = useCallback(() => {
    setResume(undefined);
    setReceipt(savedReceipt());
    setDraftSettled(false);
    void queueCommand("join").then(updateLobby).catch(() => setLobbyInterrupted(true));
  }, [updateLobby]);
  const formBackLabel = returnToServer ? ownerWorkspace.backToServer
    : managing || fixedSetup ? ownerWorkspace.backToManage : copy.backToSetup;

  function startProtocolSetup(record: OwnerSetup) {
    const saved = savedSetups.find((item) => JSON.stringify(item.entry.server) === JSON.stringify(record.entry.server) &&
      JSON.stringify(item.exit?.server) === JSON.stringify(record.exit?.server));
    setResume(undefined);
    setDetectedPair(undefined);
    setOpeningSetup(undefined);
    setFixedSetup(saved ?? record);
    setManaging(false);
    setDraftSettled(false);
    setSetup("pair");
  }

  function protocolHandoff(record: OwnerSetup, continueNow: boolean) {
    setPendingProtocolChanges((previous) => [...previous.filter((item) => item.entry.server.address !== record.entry.server.address), record]);
    if (continueNow) startProtocolSetup(record);
    else closeSetup();
  }

  const protocolInstalled = useCallback((record: OwnerSetup) => {
    setPendingProtocolChanges((previous) => previous.filter((item) => item.entry.server.address !== record.entry.server.address));
  }, []);

  function openSetup(record: OwnerSetup) {
    setSavedNotice("");
    setOpeningSetup(record);
    setManaging(true);
    setSetup(record.exit ? "pair" : "manage");
  }

  function openExample(double: boolean) {
    if (!samplePair) return;
    const entry = readServerRecord(double ? samplePair.servers.entry : practicePairServers.entry);
    const exit = double ? readServerRecord(samplePair.servers.exit) : null;
    if (!entry || (double && !exit)) return;
    openSetup({ label: double ? studio.exampleDouble : studio.exampleSingle, entry: { server: entry },
      ...(exit && { exit: { server: exit } }) });
  }

  function clearSetupChecks(records: OwnerSetup[]) {
    setSetupChecks((previous) => {
      const next = { ...previous };
      for (const { entry } of records) delete next[entry.server.address];
      return next;
    });
  }

  function importSetups(records: OwnerSetup[]) {
    const combined = mergeOwnerWorkspace(savedSetups, records);
    if (!combined) return false;
    setSavedSetups(combined);
    clearSetupChecks(records);
    return true;
  }

  function removeSetup(record: OwnerSetup) {
    setSavedSetups((previous) => previous.filter((item) => item !== record));
    clearSetupChecks([record]);
  }

  const passwordVerified: RenewedPassword = (target, password) => {
    setSavedSetups((records) => records.map((record) => updateSavedSshPassword(record, target, password)));
    setOpeningSetup((record) => record && updateSavedSshPassword(record, target, password));
  };

  function saveSetup(record: OwnerSetup) {
    const original = openingSetup ?? savedSetups.find(({ entry }) => entry.server.address === record.entry.server.address);
    const remaining = savedSetups.filter((saved) => saved !== original);
    const addresses = new Set([record.entry.server.address, record.exit?.server.address]);
    if (remaining.length >= ownerSetupLimit || remaining.some(({ entry, exit }) =>
      addresses.has(entry.server.address) || (exit && addresses.has(exit.server.address)))) {
      setSavedNotice(ownerWorkspace.conflict);
      return;
    }
    function verifiedMember(member: OwnerSetup["entry"], saved?: OwnerSetup["entry"]) {
      const same = saved && JSON.stringify(member.server) === JSON.stringify(saved.server);
      return { ...member, ...(same && saved.password && { password: saved.password }) };
    }
    const updated: OwnerSetup = {
      label: record.label === record.entry.server.address && original ? original.label : record.label,
      entry: verifiedMember(record.entry, original?.entry),
      ...(record.exit && { exit: verifiedMember(record.exit, original?.exit) }),
    };
    setSavedSetups(original ? savedSetups.map((saved) => saved === original ? updated : saved) : [...remaining, updated]);
    clearSetupChecks([updated]);
    if (openingSetup) setOpeningSetup(updated);
    setSavedNotice(ownerWorkspace.saved);
  }

  function addBundleProfile(profile: BundleProfile) {
    const key = bundleProfileKey(profile);
    const previous = bundle.findIndex((item) => bundleProfileKey(item) === key);
    if (previous === -1 && bundle.length >= bundleLimit) throw new Error(ownerWorkspace.bundleFull);
    setBundle(previous < 0 ? [...bundle, profile] : bundle.map((item, index) => index === previous ? profile : item));
    setSavedNotice(formatMessage(ownerWorkspace.bundleAdded, profile));
  }

  async function admit(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!ready || busy) return;
    const form = event.currentTarget;
    const entered = invitationField.current?.value.trim();
    if (!entered) {
      setNotice(copy.rejected);
      return;
    }
    setBusy(true);
    setNotice("");
    try {
      const response = await openHostedBrowser(entered, () => setNotice(copy.verifyingBrowser));
      if (response.status === 204) {
        form.reset();
        setNotice("");
        setAdmission(admissionFrom(entered, response));
      } else {
        setNotice(response.status === 401 ? copy.rejected
          : response.status === 429 ? copy.browserBusy
          : response.status === 403 ? copy.browserUnverified
          : copy.unavailable);
      }
    } catch {
      setNotice(copy.unavailable);
    } finally {
      setBusy(false);
    }
  }

  const sharingDraft = beta && bundle.length > 0 && (
    <ConnectionBundleDraft profiles={bundle} onClear={() => { setBundle([]); setSavedNotice(""); }}
      onRemove={(record) => setBundle((previous) => previous.filter((item) => item !== record))} />
  );

  const lockNavigation = navigationLocked || checkingLibrary || busy;
  function navigate(action: () => void) {
    if (lockNavigation) return;
    if (leaveSession.current) leaveSession.current(action);
    else action();
  }

  function manualAccess(double: boolean) {
    if (lockNavigation || (managing && (double ? setup === "pair" : setup === "manage"))) return;
    returnTo("manage", false);
    if (double) setSetup("pair");
  }

  const manualOpening = managing && !openingSetup && !detectedPair && !initialRecovery && !resume;
  const accessOptions = (manual: boolean) => <WorkspaceAccessOptions
    method={manual ? "manual" : "file"} double={setup === "pair"} disabled={lockNavigation}
    onFile={() => { if (manual && !lockNavigation) returnTo("library", false); }} onManual={manualAccess} />;

  const navigation = showWorkspaceChoices && inWorkspace && admission ? {
    practice, landing: !setup,
    key: [setup, openingSetup?.entry.server.address, initialRecovery].join("/"),
    top: <div className={studioStyles.railBlock}><h2>{studio.workspace}</h2>
      <button type="button" disabled={lockNavigation} aria-current={!setup ? "page" : undefined}
        onClick={() => navigate(() => returnTo(null, false))}><WorkspaceIcon name="LayoutGrid" />{studio.choices}</button>
      <button type="button" disabled={lockNavigation} aria-current={setup === "library" ? "page" : undefined}
        onClick={() => navigate(() => returnTo("library", false))}><WorkspaceIcon name="FolderOpen" />{studio.open}</button>
      {navigationLocked && <p>{studio.leaveHelp}</p>}
    </div>,
    library: <div className={studioStyles.railBlock}><h3>{savedSetups.length ? studio.inTab : studio.library}</h3>
      {savedSetups.length ? savedSetups.map((record) => <button key={record.entry.server.address} type="button"
        disabled={lockNavigation} aria-current={openingSetup === record ? "page" : undefined}
        onClick={() => navigate(() => { returnTo("library", false); openSetup(record); })}>
        <WorkspaceIcon name={record.exit ? "Route" : "Server"} /><span>{record.label}
          <small>{record.exit ? copy.double : copy.single}</small></span></button>)
        : exampleOpened && practice ? [false, true].map(double => <button key={String(double)} type="button"
            disabled={lockNavigation} onClick={() => navigate(() => openExample(double))}>
            <WorkspaceIcon name={double ? "Route" : "Server"} />{double ? studio.exampleDouble : studio.exampleSingle}</button>) : <p>{studio.empty}</p>}
    </div>,
  } : undefined;

  return (
    <GatewayFrame personal={false} hosted navigation={navigation}>
      {!practice && <AssistantSignInHint />}
      {setup && savedNotice && <p className={styles.draftWarning} role="status">{savedNotice}</p>}
      {setup && setup !== "library" && setup !== "delegated" && sharingDraft && (
        <details className={styles.sharingDraft}>
          <summary>{formatMessage(ownerWorkspace.reviewBundle, { count: String(bundle.length) })}</summary>
          {sharingDraft}
        </details>
      )}
      {draftExpiry && turnSeconds !== null && turnSeconds <= 30 && (
        <p className={styles.draftWarning} role="status">{turnSeconds > 0 ? queueCopy.draftWarning : queueCopy.draftExpired}</p>
      )}
      {beta && enteredWorkspace && !resume && (waiting || offered || lobby?.state === "expired" || leftQueue || lobbyInterrupted) && (
        <div className={styles.draftRenewal}>
          {waiting && <div className={styles.workerRook}><RookWaiting /></div>}
          <div className={styles.workerStatusCopy} role="status" aria-atomic="true">
            <strong>{lobbyInterrupted ? queueCopy.draftConnectionLost : offered ? queueCopy.offered : waiting ? queueCopy.waiting : queueCopy.draftRenewal}</strong>
            {lobby && (waiting || offered) && <QueueDetails state={lobby} />}
            {offered && turnSeconds !== null && <span>{formatMessage(queueCopy.turnExpires, { seconds: String(turnSeconds) })}</span>}
          </div>
          {offered && <button type="button" className="button primary" disabled={busy} onClick={() => void lobbyAction("accept")}>{queueCopy.open}</button>}
          {waiting && <button type="button" className="button secondary" disabled={busy} onClick={() => void lobbyAction("leave")}>{queueCopy.leave}</button>}
          {!waiting && !offered && (lobbyInterrupted
            ? <button type="button" className="button secondary" disabled={busy} onClick={() => void openBeta()}>{copy.retry}</button>
            : <button type="button" className="button secondary" disabled={busy} onClick={() => void lobbyAction("join")}>{queueCopy.join}</button>)}
        </div>
      )}
      {beta && (!inWorkspace || !admission) ? (
        <section className={`${styles.workspace} ${styles.workerLobby}`} aria-label={copy.workspaceAccess}>
          <div className={styles.lobbyRook}>{waiting ? <RookWaiting /> : <RookCharacter action="look" />}</div>
          <div className={styles.workerStatusCopy} role="status" aria-atomic="true">
            <h2 ref={lobbyTitle} tabIndex={-1}>
              {offered ? queueCopy.offered : waiting ? queueCopy.waiting : notice || copy.betaOpening}
            </h2>
            {lobby && (offered || waiting) && <QueueDetails state={lobby} />}
            {offered && turnSeconds !== null && <span>{formatMessage(queueCopy.turnExpires, { seconds: String(turnSeconds) })}</span>}
            {lobby?.state === "expired" && <span>{queueCopy.turnExpired}</span>}
          </div>
          {receipt && <SavedOperationStatus receipt={receipt} />}
          <div className="button-row">
            {offered && (
              <button type="button" className="button primary" disabled={busy} onClick={() => void lobbyAction("accept")}>
                {queueCopy.open}
              </button>
            )}
            {(waiting || offered) && <button type="button" className="button secondary" disabled={busy} onClick={() => void lobbyAction("leave")}>{queueCopy.leave}</button>}
            {!busy && !waiting && !offered && <button type="button" className="button secondary" onClick={() => void openBeta()}>{leftQueue || lobby?.state === "expired" ? queueCopy.join : copy.retry}</button>}
          </div>
        </section>
      ) : admission ? (
        canChooseSetup && !setup ? (
          <section className={`${styles.workspace} ${showWorkspaceChoices ? styles.pairWorkspace : ""}`}>
            <h2 ref={setupTitle} tabIndex={-1} className={showWorkspaceChoices ? styles.betaChoiceHeading : undefined}>
              {showWorkspaceChoices ? copy.chooseBeta : copy.choose}
            </h2>
            {showWorkspaceChoices && <p className={studioStyles.lead}>{studio.intro}</p>}
            {receipt && <SavedOperationStatus receipt={receipt} />}
            <div className={`${styles.setupChoices} ${showWorkspaceChoices ? `${styles.betaChoices} ${studioStyles.choices}` : ""}`}>
              <button type="button" className={styles.setupCard} disabled={checkingLibrary} onClick={() => choose("single")}>
                {showWorkspaceChoices && <span className={studioStyles.choiceIcon}><WorkspaceIcon name="Server" /></span>}
                <strong>{showWorkspaceChoices ? studio.single : copy.single}</strong>
                <span>{copy.singleDetail}</span>
                {showWorkspaceChoices ? <CompactNetworkScene mode="single" /> : <SetupRoute />}
              </button>
              {canPair && (
                <button type="button" className={styles.setupCard} disabled={checkingLibrary} onClick={() => choose("pair")}>
                  {showWorkspaceChoices && <span className={studioStyles.choiceIcon}><WorkspaceIcon name="Route" /></span>}
                <strong>{showWorkspaceChoices ? studio.double : copy.double}</strong>
                  <span>{copy.doubleDetail}</span>
                  {showWorkspaceChoices ? <CompactNetworkScene mode="two" /> : <SetupRoute pair />}
                </button>
              )}
              {showWorkspaceChoices && (
                <button type="button" className={styles.setupCard} onClick={() => choose("library")}>
                  <span className={studioStyles.choiceIcon}><WorkspaceIcon name="FolderOpen" /></span>
                  <strong>{copy.manageExisting}</strong>
                  <span>{copy.manageDetail}</span>
                  <CompactManagementScene />
                </button>
              )}
              {admission.delegated && (
                <button type="button" className={`${styles.setupCard} ${styles.setupDelegate}`} disabled={checkingLibrary} onClick={() => setSetup("delegated")}>
                  <strong>{delegatedAdministrator.entry}</strong>
                  <span>{delegatedAdministrator.detail}</span>
                </button>
              )}
            </div>
            {beta && admission.ubuntuReinstall && <button className={studioStyles.back} type="button"
              onClick={() => { choose("manage"); setInitialRecovery(true); }}>
              <WorkspaceIcon name="RotateCcw" />{studio.recovery}</button>}
            {beta && lobby?.state === "admitted" && <WorkspaceReadiness state={lobby} />}
          </section>
        ) : setup === "library" ? (
          <section className={`${styles.workspace} ${styles.pairWorkspace}`}>
            <button type="button" className={studioStyles.back} disabled={checkingLibrary}
              onClick={() => returnTo(null, false)}><Icon name="back" />{studio.choices}</button>
            <div ref={(node) => { setupTitle.current = node?.querySelector("h2") ?? null; }}>
              {accessOptions(false)}
            </div>
            {pendingProtocolChanges.map((record) => <button className="button secondary" type="button" key={record.entry.server.address}
              disabled={checkingLibrary} onClick={() => startProtocolSetup(record)}>
              {formatMessage(pair.reconfigure.resume, { label: record.label })}
            </button>)}
            {practice && <section className={studioStyles.filePanel}>
              <h3>{exampleOpened ? studio.exampleSelect : studio.file}</h3>
              {exampleOpened ? <div className="button-row" role="group" aria-label={studio.exampleSelect}>
                {[false, true].map(double => <button key={String(double)} className="button secondary" type="button"
                  onClick={() => openExample(double)}><WorkspaceIcon name={double ? "Route" : "Server"} />
                  {double ? studio.exampleDouble : studio.exampleSingle}</button>)}
              </div> : <>
                <p>{studio.exampleHelp}</p>
                <button type="button" className="button primary" onClick={() => setExampleOpened(true)}>{studio.exampleFile}</button>
              </>}
            </section>}
            {beta && <OwnerWorkspace setups={savedSetups} checks={setupChecks} onLoad={importSetups}
              onOpen={openSetup} onChecking={setCheckingLibrary}
              onCheck={(address, status) => setSetupChecks((previous) => ({ ...previous, [address]: status }))}
              onRename={(setup, label) => setSavedSetups((items) => items.map((item) =>
                item.entry.server.address === setup.entry.server.address && item.entry.server.fingerprint === setup.entry.server.fingerprint
                  ? { ...item, label } : item))}
              onRemove={removeSetup} />}
            {sharingDraft}
          </section>
        ) : setup === "delegated" ? (
          <AdminSignIn invite={admission.invite} onClose={() => setSetup(null)} />
        ) : (canChooseSetup ? setup === "pair" : admission.pair) ? (
          <PairInspection
            key={fixedSetup ? "new-protocols" : "pair"}
            accessOptions={manualOpening && showWorkspaceChoices ? accessOptions(true) : undefined}
            onNavigationLockChange={registerNavigation}
            practicePair={samplePair}
            fixedSetup={fixedSetup}
            onProtocolHandoff={showWorkspaceChoices ? protocolHandoff : undefined}
            onProtocolInstalled={protocolInstalled}
            practice={practice}
            connectGuide={connectGuide}
            invite={admission.invite}
            pairRebuild={admission.pairRebuild}
            pairExitChoices={admission.pairExitChoices}
            allPairMethods={admission.allPairMethods}
            hostedDiscovery={admission.discovery}
            hostedAssistant={admission.assistant}
            flexibleTargets={admission.flexibleTargets}
            changeSetupType={canChooseSetup ? backFromForm : undefined}
            backLabel={formBackLabel}
            manageExisting={managing}
            detectedPair={detectedPair}
            takeDetectedPassword={takeDetectedPassword}
            resumeSession={resume?.mode === "pair" ? resume.token : undefined}
            resumeReceipt={receipt?.mode === "pair" ? receipt : undefined}
            connectionStarted={beta ? connectionStarted : undefined}
            savedSetup={openingSetup}
            onSaveOwnerSetup={beta ? saveSetup : undefined}
            onPasswordVerified={beta ? passwordVerified : undefined}
            onCloseOwnerSetup={showWorkspaceChoices ? closeSetup : undefined}
            onBundleProfile={beta ? addBundleProfile : undefined}
          />
        ) : (
          <ServerSetup
            practiceGateway={sampleSingle}
            initialRecovery={initialRecovery}
            accessOptions={manualOpening && showWorkspaceChoices ? accessOptions(true) : undefined}
            onNavigationLockChange={registerNavigation}
            practice={practice}
            connectGuide={connectGuide}
            invite={admission.invite}
            hostedReinstall={admission.ubuntuReinstall}
            hostedEcdsa={admission.ecdsa}
            hostedDiscovery={admission.discovery}
            hostedAssistant={admission.assistant}
            changeSetupType={canChooseSetup ? backFromForm : undefined}
            backLabel={formBackLabel}
            manageExisting={setup === "manage"}
            onPairDetected={setup === "manage" && beta && canPair ? openDetectedPair : undefined}
            onRecoveryFinished={beta ? renewAfterRecovery : undefined}
            onOpenPairRecord={setup === "manage" && beta && canPair ? () => setSetup("pair") : undefined}
            resumeSession={resume?.mode === "single" ? resume.token : undefined}
            resumeReceipt={receipt?.mode === "single" ? receipt : undefined}
            connectionStarted={beta ? connectionStarted : undefined}
            savedSetup={openingSetup}
            onSaveOwnerSetup={beta ? saveSetup : undefined}
            onPasswordVerified={beta ? passwordVerified : undefined}
            onCloseOwnerSetup={showWorkspaceChoices ? closeSetup : undefined}
            onBundleProfile={beta ? addBundleProfile : undefined}
          />
        )
      ) : (
        <section className={styles.workspace}>
          <h2>{copy.heading}</h2>
          <p>{copy.intro}</p>
          <form method="post" onSubmit={admit} autoComplete="off">
            <fieldset disabled={!ready || busy}>
              <label>
                {copy.invitation}
                <input
                  ref={invitationField}
                  type="password"
                  required
                  maxLength={64}
                />
              </label>
              <button className="button primary" type="submit">
                {copy.open}
              </button>
            </fieldset>
          </form>
          <p className={styles.notice} role="status">
            {notice}
          </p>
        </section>
      )}
      {practice && <p className={studioStyles.demoNote}>{sample.practiceBoundary}</p>}
    </GatewayFrame>
  );
}
