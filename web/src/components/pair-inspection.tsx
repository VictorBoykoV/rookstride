"use client";

import type { WorkspaceNavigationGuard } from "./workspace-guide-slot";

import type { OwnerSetup } from "@/lib/browser-record-file";
import { deviceExport, type BundleProfile, type DeviceExportTarget } from "@/lib/connection-bundle";
import { downloadWorkspaceFile, SaveOwnerWorkspace, useProfileShare, SupportReport } from "./owner-workspace";

import {
  Fragment,
  useCallback,
  useEffect,
  useRef,
  useState,
  type FormEvent,
  type ReactNode,
} from "react";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { singleVpnCatalog, hostedPairExits, isMixedPairEntry, isMixedPairExit, pairExitPorts, pairProfileExtension, profileDownloadFilename, readServerRecord, serverDownloadFilename, validVpnPassword, webSupportReport } from "@/lib/gateway-input.mjs";
import { createPracticePair } from "@/lib/practice-gateway";
import { gatewayMessage } from "@/lib/gateway-messages";
import { hostedRequestHeaders, rememberWorkspace, savedReceipt, type OperationReceipt } from "@/lib/hosted-admission-client";
import { focusWorkspaceStep } from "./gateway-frame";
import { DownloadNames, InstallationProgress, ManagementNav, ProtocolGrid, ServerRecordPanel, WorkspaceGuide, type ManagementArea, type WorkspaceStep } from "./guided-workspace";
import guidedStyles from "./guided-details.module.css";
import { Icon } from "./icons";
import { PairObservations, PairRuntimeInfo } from "./pair-observations";
import { PairMemberRecovery, type RecoveryView } from "./pair-member-recovery";
import { clearPairReplacement, PairManagement, pairLogin, readPairFile, SamplePairServer, savePairFile } from "./pair-management";
import { HostedAssistantAccess } from "./hosted-assistant-access";
import { AssistantSetupAccess } from "./assistant-setup-access";
import { SavedOperationStatus, useWorkerQueue, WorkerQueueCancelled, WorkerQueueContext, WorkerQueueStatus } from "./worker-queue";
import {
  PairRebuild,
  rebuildOperation,
  type RebuildState,
} from "./pair-rebuild";
import {
  clearServerPassword,
  EncryptedServerRecordDownload,
  fillServerRecord,
  PasswordField,
  pinServerConnection,
  readServerConnection,
  SavedServerRecordInput,
  ServerConnectionFields,
  type DetectedPair,
  useHostKeyReview,
} from "./server-connection-fields";
import { useSshPasswordRenewal, VerifiedOwnerAccess, type RenewedAccess, type RenewedPassword } from "./ssh-password-renewal";
import studio from "./workspace-access.module.css";
import styles from "./server-setup.module.css";

const roles = ["entry", "exit"] as const;
type Role = (typeof roles)[number];
type Method = keyof typeof pairExitPorts;
const methods = Object.keys(pairExitPorts) as Method[];
const sessionPattern = /^[A-Za-z0-9_-]{43}$/;
const approvalPattern = /^[A-Za-z0-9_-]{32}$/;
type NodeState =
  "ready" | "occupied" | "unsupported" | "unavailable" | "identityMismatch";
type Inspection = Record<
  Role,
  { state: NodeState; os?: string }
>;
type PairReview = Record<
  Role,
  { address: string; os: string }
> & {
  login: string;
  entryProtocol?: Exclude<keyof typeof pairExitPorts, "awg">;
  exitProtocol?: Exclude<keyof typeof pairExitPorts, "awg">;
  exitReplacementReview?: true;
  memberReplacement?: true;
};
type Progress = {
  state:
    | "reviewed"
    | "installing"
    | "installed"
    | "removing"
    | "removed"
    | "needsAttention"
    | "unavailable"
    | "expired";
  stage?: string;
  reconfigure?: boolean;
};

function postPair(
  invite: string | undefined,
  body: { action: string },
  session?: string,
  signal?: AbortSignal,
  dispatch?: ReturnType<typeof useWorkerQueue>["request"],
  started?: () => void,
) {
  const path = invite === undefined ? "/api/gateway" : "/vpn/api";
  const options: RequestInit = {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      ...(["pairRehearse", "pairRebuildReview", "pairRebuildResume", "pairRecoverReconnect"].includes(
        body.action,
      ) && { "X-Rookstride-Recovery": "1" }),
      ...hostedRequestHeaders(invite),
      ...(session && { Authorization: `Bearer ${session}` }),
    },
    body: JSON.stringify(body),
    cache: "no-store",
    signal,
  };
  return dispatch ? dispatch(path, body, options, started) : fetch(path, options);
}

async function pairProgress(response: Response): Promise<Progress> {
  if (response.status === 401) return { state: "expired" };
  if (!response.ok) return { state: "unavailable" };
  const result = await response.json().catch(() => null);
  switch (result?.state) {
    case "reviewed":
    case "installed":
    case "needsAttention":
      return { state: result.state };
    case "removed":
      return { state: "removed", reconfigure: result.reconfigure === true };
    case "installing":
    case "removing":
      return {
        state: result.state,
        stage: typeof result.stage === "string" ? result.stage : undefined,
      };
    default:
      return { state: "unavailable" };
  }
}

export function PairInspection({
  practice = false,
  practicePair,
  invite,
  pairRebuild = false,
  pairExitChoices = false,
  allPairMethods = false,
  hostedDiscovery = false,
  hostedAssistant = false,
  flexibleTargets = false,
  changeSetupType,
  backLabel,
  accessOptions,
  onNavigationLockChange,
  manageExisting = false,
  detectedPair,
  takeDetectedPassword,
  resumeSession,
  resumeReceipt,
  connectionStarted,
  savedSetup,
  fixedSetup,
  onProtocolHandoff,
  onProtocolInstalled,
  onSaveOwnerSetup,
  onPasswordVerified,
  onCloseOwnerSetup,
  onBundleProfile,
  connectGuide = "/connect",
}: {
  practice?: boolean;
  practicePair?: ReturnType<typeof createPracticePair>;
  invite?: string;
  pairRebuild?: boolean;
  pairExitChoices?: boolean;
  allPairMethods?: boolean;
  hostedDiscovery?: boolean;
  hostedAssistant?: boolean;
  flexibleTargets?: boolean;
  changeSetupType?: () => void;
  backLabel?: string;
  accessOptions?: ReactNode;
  onNavigationLockChange?: WorkspaceNavigationGuard;
  manageExisting?: boolean;
  detectedPair?: DetectedPair;
  takeDetectedPassword?: () => string;
  resumeSession?: string;
  resumeReceipt?: OperationReceipt;
  connectionStarted?: () => void;
  savedSetup?: OwnerSetup;
  fixedSetup?: OwnerSetup;
  onProtocolHandoff?: (setup: OwnerSetup, continueNow: boolean) => void;
  onProtocolInstalled?: (setup: OwnerSetup) => void;
  onSaveOwnerSetup?: (setup: OwnerSetup) => void;
  onPasswordVerified?: RenewedPassword;
  onCloseOwnerSetup?: () => void;
  onBundleProfile?: (profile: BundleProfile) => void;
  connectGuide?: string;
}) {
  const copy = useMessages("manage");
  const text = copy.pair;
  const hosted = invite !== undefined;
  const beta = invite === "";
  const [simulation] = useState(() => practice ? practicePair ?? createPracticePair() : null);
  const { request: dispatch, status: queueStatus } = useWorkerQueue(beta && !practice, "pair");
  const waitingForWorker = queueStatus.activity?.phase === "waiting";
  const sendPair = useCallback((body: { action: string; [key: string]: unknown }, session?: string, signal?: AbortSignal, started?: () => void) =>
    simulation ? Promise.resolve(simulation.request(body, session))
      : postPair(invite, body, session, signal, dispatch, started), [dispatch, invite, simulation]);
  const checkProgress = useCallback((session: string, signal: AbortSignal) =>
    sendPair({ action: "pairStatus" }, session, signal).then(pairProgress), [sendPair]);
  const [ready, setReady] = useState(false);
  const [busy, setBusy] = useState<
    | "inspect"
    | "review"
    | "adopt"
    | "apply"
    | "status"
    | "profile"
    | "manage"
    | "rebuild"
    | "remove"
    | "close"
    | null
  >(null);
  const [inspection, setInspection] = useState<Inspection | null>(null);
  const [checked, setChecked] = useState<{ session: string; addresses: Record<Role, string> } | null>(null);
  const [methodsByRole, setMethodsByRole] = useState<Partial<Record<Role, Method>>>({});
  const [catalogRole, setCatalogRole] = useState<Role>("entry");
  const [reviewingSetup, setReviewingSetup] = useState(false);
  const [notice, setNotice] = useState("");
  const [diagnosis, setDiagnosis] = useState<ReturnType<typeof webSupportReport>>();
  const [lastReceipt, setLastReceipt] = useState<OperationReceipt>();
  const [session, setCurrentSession] = useState(resumeSession ?? "");
  const profileShare = useProfileShare(session, setNotice);
  const [rehydrating, setRehydrating] = useState(Boolean(resumeSession));
  const [serverRecords, setServerRecords] = useState<Record<Role, NonNullable<ReturnType<typeof readServerRecord>>> | null>(null);
  const setSession = useCallback((value: string) => {
    setCurrentSession(value);
    if (beta && !practice) rememberWorkspace("pair", value);
  }, [beta, practice]);
  const [recoveryOpen, setRecoveryOpen] = useState(false);
  const [recoveryRole, setRecoveryRole] = useState<Role>();
  const [recoverySetup, setRecoverySetup] = useState<OwnerSetup>();
  const [recoveryView, setRecoveryView] = useState<RecoveryView>();
  const [review, setReview] = useState<PairReview | null>(null);
  const [approval, setApproval] = useState<string>();
  const profileDetails = useRef<HTMLHeadingElement>(null);
  const [fileLabel, setFileLabel] = useState("");
  const [destination, setDestination] = useState<"connect" | "manage">(manageExisting || resumeSession ? "manage" : "connect");
  const [area, setArea] = useState<ManagementArea>("overview");
  const [progress, setProgress] = useState<Progress>({ state: "reviewed" });
  const [rebuildState, setRebuildState] = useState<RebuildState>("idle");
  const [reconnecting, setReconnecting] = useState("");
  const [reconnectEpoch, setReconnectEpoch] = useState(0);
  const [rebuildView, resetRebuildView] = useState(0);
  const [passwordEpoch, resetPasswordVisibility] = useState(0);
  const passwordRenewal = useSshPasswordRenewal(onPasswordVerified);
  const [renewedAccess, setRenewedAccess] = useState<RenewedAccess>();
  const { review: reviewHostKeys, dialog: hostKeyDialog } = useHostKeyReview();
  const rebuildActive = rebuildState !== "idle";
  const navigationLocked = Boolean(busy || session || checked || rehydrating || renewedAccess || recoveryOpen || rebuildActive || reconnecting);
  useEffect(() => {
    const canLeave = progress.state === "installed" && !busy && !rebuildActive && !recoveryOpen && !renewedAccess && !rehydrating;
    onNavigationLockChange?.(navigationLocked && !canLeave, canLeave ? next => close(false, next) : undefined);
  });
  useEffect(() => () => onNavigationLockChange?.(false), [onNavigationLockChange]);
  const canSwapServers = !hosted || flexibleTargets;
  const canChooseBothProtocols = canSwapServers || allPairMethods;
  const canChooseExit = canChooseBothProtocols || pairExitChoices || pairRebuild;
  const canDiscover = !practice && (!hosted || hostedDiscovery) && !reconnecting;
  const connectionForm = useRef<HTMLFormElement>(null);
  const detectedPrefilled = useRef(false);
  const request = useRef<AbortController | null>(null);
  const setupHeading = useRef<HTMLHeadingElement>(null);
  const protocolHeading = useRef<HTMLHeadingElement>(null);
  const reviewHeading = useRef<HTMLHeadingElement>(null);

  useEffect(() => {
    if (!ready || simulation || fixedSetup || !savedSetup?.exit || !connectionForm.current) return;
    fillServerRecord(connectionForm.current, savedSetup.entry.server, "entry-", savedSetup.entry.password);
    fillServerRecord(connectionForm.current, savedSetup.exit.server, "exit-", savedSetup.exit.password);
  }, [ready, savedSetup, recoveryOpen, fixedSetup, simulation]);

  useEffect(() => {
    if (fixedSetup && progress.state === "installed") onProtocolInstalled?.(fixedSetup);
  }, [fixedSetup, progress.state, onProtocolInstalled]);

  useEffect(() => {
    if (!detectedPair || detectedPrefilled.current || !connectionForm.current) return;
    const { role, peerAddress, connection } = detectedPair;
    const peerRole = role === "entry" ? "exit" : "entry";
    const form = connectionForm.current;
    fillServerRecord(form, connection, role + "-", takeDetectedPassword?.());
    const peer = form.elements.namedItem(peerRole + "-address") as HTMLInputElement;
    peer.value = peerAddress;
    detectedPrefilled.current = true;
  }, [detectedPair, takeDetectedPassword]);

  function readPairRecords(servers: { entry?: unknown; exit?: unknown } | null | undefined) {
    const entry = readServerRecord(servers?.entry);
    const exit = readServerRecord(servers?.exit);
    return entry && exit ? { entry, exit } : null;
  }

  useEffect(() => {
    setReady(true);
    return () => request.current?.abort();
  }, []);
  useEffect(() => {
    if (!resumeSession) return;
    const controller = new AbortController();
    void (async () => {
      try {
        const response = await sendPair({ action: "pairStatus" }, resumeSession, controller.signal);
        const next = await pairProgress(response.clone());
        const { pair, approval, servers, recovery } = response.ok ? await response.json() : {};
        if (controller.signal.aborted) return;
        if (recovery && /^[a-f0-9]{32}$/.test(recovery.review) && roles.includes(recovery.role)) {
          setRecoveryOpen(true);
          setRecoveryView(recovery);
          return;
        }
        if (typeof pair?.login !== "string" || !pairLogin.test(pair.login) ||
            !roles.every((role) => typeof pair[role]?.address === "string" && typeof pair[role].os === "string")) {
          if ([401, 403, 404, 410].includes(response.status)) setSession("");
          setNotice(text.progress[next.state === "expired" ? "expired" : "unavailable"]);
          return;
        }
        setReview(pair);
        setApproval(typeof approval === "string" && approvalPattern.test(approval) ? approval : undefined);
        setServerRecords(readPairRecords(servers));
        setProgress(next);
      } catch {
        if (!controller.signal.aborted) setNotice(text.progress.unavailable);
      } finally {
        if (!controller.signal.aborted) setRehydrating(false);
      }
    })();
    return () => controller.abort();
  }, [resumeSession, sendPair, setSession, text.progress]);
  useEffect(() => {
    if (changeSetupType) focusWorkspaceStep(setupHeading.current);
  }, [changeSetupType]);
  useEffect(() => {
    if (checked) focusWorkspaceStep(protocolHeading.current);
  }, [checked]);
  useEffect(() => {
    if (review) reviewHeading.current?.focus();
  }, [review]);

  useEffect(() => {
    if (!session || !["installing", "removing"].includes(progress.state))
      return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    const interval = simulation ? 400 : 2000;
    async function poll() {
      const update = await checkProgress(session, controller.signal).catch((): Progress => ({ state: "unavailable" }));
      if (controller.signal.aborted) return;
      setProgress(update);
      if (beta && ["expired", "unavailable"].includes(update.state)) setLastReceipt(savedReceipt());
      if (update.state === progress.state) timer = setTimeout(poll, interval);
    }
    timer = setTimeout(poll, interval);
    return () => {
      clearTimeout(timer);
      controller.abort();
    };
  }, [beta, checkProgress, session, progress.state, simulation]);

  const postRebuild = useCallback(
    async (body: { action: string }, signal: AbortSignal) => {
      const response = await sendPair(body, session, signal);
      if (
        response.status !== 401 ||
        !session ||
        body.action !== "pairRebuildStatus"
      )
        return response;
      const scoped = await sendPair(body, undefined, signal);
      if (scoped.ok && !signal.aborted) setSession("");
      return scoped;
    },
    [sendPair, session, setSession],
  );

  async function perform(
    action: NonNullable<typeof busy>,
    work: (signal: AbortSignal) => Promise<void>,
    fallback: string,
  ) {
    if (request.current) return;
    const controller = new AbortController();
    request.current = controller;
    setBusy(action);
    setNotice("");
    try {
      await work(controller.signal);
    } catch (error) {
      if (!controller.signal.aborted && !(error instanceof WorkerQueueCancelled)) setNotice(fallback);
    } finally {
      if (!controller.signal.aborted) setBusy(null);
      request.current = null;
    }
  }

  function swapServers() {
    const form = connectionForm.current;
    if (!form || request.current) return;
    for (const name of ["address", "sshPort", "fingerprint", "keyType", "sshUser", "password"]) {
      const entry = form.elements.namedItem(`entry-${name}`) as HTMLInputElement | HTMLSelectElement;
      const exit = form.elements.namedItem(`exit-${name}`) as HTMLInputElement | HTMLSelectElement;
      const originalEntry = entry.value;
      entry.value = exit.value;
      exit.value = originalEntry;
    }
    resetPasswordVisibility((previous) => previous + 1);
  }

  function rememberPairRecords(nodes: Record<Role, ReturnType<typeof readServerConnection>>, passwords: Record<Role, string>) {
    const [entry, exit] = roles.map((role) => {
      const { address, sshPort, fingerprint, keyType, sshUser } = nodes[role];
      return readServerRecord({ version: keyType ? 2 : 1, address, sshPort, fingerprint, ...(keyType && { keyType }), ...(sshUser && { sshUser }) });
    });
    setServerRecords(entry && exit ? { entry, exit } : null);
    const changed = roles.filter(role => passwordRenewal.verifiedRoles.current.includes(role) ||
      detectedPair?.renewed && detectedPair.role === role && detectedPair.connection.address === nodes[role].address &&
      detectedPair.connection.fingerprint === nodes[role].fingerprint);
    if (beta && entry && exit && changed.length) setRenewedAccess({
      setup: { label: savedSetup?.label || fixedSetup?.label || entry.address,
        entry: { server: entry, password: passwords.entry }, exit: { server: exit, password: passwords.exit } }, changed,
    });
  }

  async function saveServer(role: Role) {
    if (!serverRecords) return;
    const response = new Response(JSON.stringify(serverRecords[role], null, 2) + "\n", {
      headers: { "Content-Type": "application/octet-stream" },
    });
    const filename = serverDownloadFilename({ ...serverRecords[role], role, label: fileLabel });
    if (await savePairFile(response, filename, new AbortController().signal)) {
      setNotice(copy.live.notices.serverRecordSaved);
    }
  }

  function openDestination(next: "connect" | "manage") {
    setDestination(next);
    if (next === "manage") setArea("overview");
    requestAnimationFrame(() => focusWorkspaceStep(setupHeading.current));
  }

  function check(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!ready || request.current) return;
    setDiagnosis(undefined);
    const submitter = (event.nativeEvent as SubmitEvent).submitter;
    const reconnectingPair = pairRebuild && rebuildOperation.test(reconnecting);
    const adopted = !reconnectingPair && (manageExisting ||
      submitter instanceof HTMLButtonElement && submitter.value === "adopt");
    const form = event.currentTarget;
    const data = new FormData(form);
    function connection(role: Role) {
      const fixed = fixedSetup?.[role];
      if (!fixed) return readServerConnection(data, role + "-");
      const { address, sshPort, fingerprint, keyType, sshUser } = fixed.server;
      return { address, sshPort, fingerprint, ...(sshUser && { sshUser }),
        ...(keyType === "ecdsa-sha2-nistp256" && { keyType }), password: data.get(role + "-password") };
    }
    const nodes = { entry: connection("entry"), exit: connection("exit") };
    resetPasswordVisibility((previous) => previous + 1);
    setInspection(null);
    const fallback = reconnectingPair
      ? text.rebuild.reconnectFailed
      : adopted
        ? text.adoptFailed
        : text.unreadable;
    void perform(
      reconnectingPair
        ? "rebuild"
        : adopted
          ? "adopt"
          : "inspect",
      async (signal) => {
        const unpinned = roles.filter((role) => !nodes[role].fingerprint);
        if (canDiscover && unpinned.length) {
          const accepted = await reviewHostKeys(
            unpinned.map((role) => ({ label: text[role], connection: nodes[role] })),
            (body) => sendPair(body, undefined, signal),
            beta,
          ).catch((error) => {
            if (error instanceof WorkerQueueCancelled) throw error;
            if (!signal.aborted) setNotice(error instanceof Error && error.name !== "TypeError"
              ? error.message : copy.live.firstConnectionFailed);
            return false;
          });
          if (!accepted || signal.aborted) return;
          for (const role of unpinned) pinServerConnection(form, nodes[role], role + "-");
        }
        const response = await passwordRenewal.check(nodes, () => sendPair(
          {
            action: reconnectingPair
              ? "pairRebuildReconnect"
              : adopted
                ? "pairAdopt"
                : "pairInspect",
            ...nodes,
            ...(reconnectingPair && { operation: reconnecting }),
          },
          undefined,
          signal,
          () => {
            for (const role of roles) clearServerPassword(form, data, role + "-");
            connectionStarted?.();
          },
        ), (body) => sendPair(body, undefined, signal));
        const passwords = { entry: String(nodes.entry.password ?? ""), exit: String(nodes.exit.password ?? "") };
        for (const role of roles) nodes[role].password = null;
        if (!response) return;
        const result = await response.json().catch(() => null);
        if (!response.ok) {
          setDiagnosis(webSupportReport("pair", result?.messageKey, undefined, undefined, undefined));
          setNotice(gatewayMessage(copy.gateway, result?.messageKey, fallback));
          return;
        }
        if (reconnectingPair) {
          if (
            result?.operation !== reconnecting ||
            typeof result?.session !== "string" ||
            !sessionPattern.test(result.session) ||
            (result.entryProtocol !== undefined && !isMixedPairEntry(result.entryProtocol)) ||
            (result.exitProtocol !== undefined && !isMixedPairExit(result.exitProtocol)) ||
            result.pair?.entryProtocol !== result.entryProtocol ||
            result.pair?.exitProtocol !== result.exitProtocol
          ) {
            setNotice(fallback);
            return;
          }
          setSession(result.session);
          setReconnecting("");
          setReconnectEpoch((current) => current + 1);
          return;
        }
        if (adopted) {
          if (
            result?.state !== "installed" ||
            typeof result.session !== "string" ||
            !sessionPattern.test(result.session) ||
            typeof result.pair?.login !== "string" ||
            !pairLogin.test(result.pair.login) ||
            (result.pair.entryProtocol !== undefined && !isMixedPairEntry(result.pair.entryProtocol)) ||
            (result.pair.exitProtocol !== undefined && !isMixedPairExit(result.pair.exitProtocol)) ||
            !roles.every(
              (role) =>
                result.pair?.[role]?.address === nodes[role].address &&
                typeof result.pair[role].os === "string",
            )
          ) {
            setNotice(fallback);
            return;
          }
          setSession(result.session);
          rememberPairRecords(nodes, passwords);
          setReview(result.pair);
          setApproval(undefined);
          setProgress({ state: "installed" });
          return;
        }
        if (
          !roles.every((role) =>
            Object.hasOwn(text.states, result?.[role]?.state ?? ""),
          )
        ) {
          setNotice(fallback);
          return;
        }
        const display: Inspection = { entry: result.entry, exit: result.exit };
        if (roles.every((role) => display[role].state === "ready")) {
          if (typeof result.session !== "string" || !sessionPattern.test(result.session)) {
            setNotice(fallback);
            return;
          }
          setChecked({ session: result.session, addresses: { entry: nodes.entry.address, exit: nodes.exit.address } });
          rememberPairRecords(nodes, passwords);
          setMethodsByRole(beta ? {} : { entry: "awg", exit: "awg" });
          setCatalogRole("entry");
          setReviewingSetup(false);
        }
        setInspection(display);
      },
      fallback,
    );
  }

  async function forgetCheck(session: string, signal: AbortSignal) {
    const response = await sendPair({ action: "pairClose" }, session, signal);
    if ((!response.ok && response.status !== 401) || signal.aborted) return false;
    setChecked(null);
    setInspection(null);
    requestAnimationFrame(() => focusWorkspaceStep(setupHeading.current));
    return true;
  }

  function reviewProtocols(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!checked || request.current || (beta && (!reviewingSetup || !methodsByRole.entry || !methodsByRole.exit))) return;
    const form = event.currentTarget;
    const login = String(new FormData(form).get("login") ?? "").trim();
    if (!pairLogin.test(login)) {
      setNotice(text.invalidLogin);
      (form.elements.namedItem("login") as HTMLInputElement).focus();
      return;
    }
    const entryProtocol = canChooseBothProtocols && isMixedPairEntry(methodsByRole.entry)
      ? methodsByRole.entry : undefined;
    const exitProtocol = canChooseExit && isMixedPairExit(methodsByRole.exit)
      ? methodsByRole.exit : undefined;
    void perform("review", async (signal) => {
      const intent = {
        action: "pairReview",
        login,
        ...(entryProtocol && { entryProtocol }),
        ...(exitProtocol && { exitProtocol }),
      };
      const response = await sendPair(intent, checked.session, signal);
      const result = await response.json().catch(() => null);
      if (signal.aborted) return;
      if (
        !response.ok || result?.state !== "reviewed" || result.session !== checked.session ||
        (beta && (typeof result.approval !== "string" || !approvalPattern.test(result.approval))) ||
        result.pair?.login !== login || result.pair.entryProtocol !== entryProtocol ||
        result.pair.exitProtocol !== exitProtocol || !roles.every((role) =>
          result.pair?.[role]?.address === checked.addresses[role] &&
          typeof result.pair[role].os === "string",
        )
      ) {
        await forgetCheck(checked.session, signal);
        setNotice(gatewayMessage(copy.gateway, result?.messageKey, text.reconnectForReview));
        return;
      }
      setChecked(null);
      setInspection(null);
      setSession(result.session);
      setReview(result.pair);
      setApproval(result.approval);
      setProgress({ state: "reviewed" });
    }, text.reviewFailed);
  }

  function install(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    const data = new FormData(event.currentTarget);
    if (progress.state !== "reviewed" || data.get("confirmed") !== "on") return;
    if (beta && !approval) {
      setNotice(text.reconnectForReview);
      return;
    }
    const vpnPassword = data.get("vpnPassword");
    if (review?.entryProtocol === "ikev2" && !validVpnPassword(vpnPassword)) {
      setNotice(text.invalidVpnPassword);
      return;
    }
    const form = event.currentTarget;
    changePair("apply", { action: "pairApply", confirmed: true,
      ...(approval && { review: approval }),
      ...(review?.entryProtocol === "ikev2" && { vpnPassword }) }, () => form.reset());
  }

  function changePair(
    action: "apply" | "remove",
    body: { action: string; [key: string]: unknown },
    started?: () => void,
  ) {
    const fallback =
      action === "apply" ? text.applyFailed : text.management.removeUnconfirmed;
    void perform(
      action,
      async (signal) => {
        const outcome = await sendPair(body, session, signal, started)
          .then(pairProgress)
          .catch((error): Progress => {
            if (error instanceof WorkerQueueCancelled) throw error;
            return { state: "unavailable" };
          });
        const update =
          outcome.state === "unavailable" && !signal.aborted
            ? await checkProgress(session, signal).catch(
                (): Progress => ({
                  state: "unavailable",
                }),
              )
            : outcome;
        if (signal.aborted) return;
        if (action === "apply" && ["installing", "installed"].includes(update.state)) setDestination("connect");
        setProgress(update);
        if (
          update.state === "reviewed" ||
          (action === "remove" && update.state === "installed")
        )
          setNotice(fallback);
      },
      fallback,
    );
  }

  function refresh() {
    void perform(
      "status",
      async (signal) => {
        setProgress(await checkProgress(session, signal));
      },
      text.progress.unavailable,
    );
  }

  async function managementRequest(
    body: { action: string },
    signal: AbortSignal,
  ) {
    const response = await sendPair(body, session, signal);
    if (response.status === 401 && !signal.aborted)
      setProgress({ state: "expired" });
    return response;
  }

  function download(login?: string, toBundle = false, target: DeviceExportTarget = "native", password?: string) {
    if (!review || progress.state !== "installed") return;
    void perform(
      "profile",
      async (signal) => {
        const response = await managementRequest(
          { action: "pairProfile", ...(login && { login }), ...((target === "managed" || target === "shareManaged" ||
            (target === "signIn" && review.entryProtocol === "ikev2" && password === undefined)) && { includeVpnPassword: true }) },
          signal,
        );
        if (response.status === 401) return;
        const format = review.entryProtocol ?? "awg";
        const filename = beta ? profileDownloadFilename({
          address: review.entry.address, label: fileLabel, login: login ?? review.login, method: format,
          exitMethod: review.exitProtocol ?? "awg", generation: serverRecords?.entry?.fingerprint,
        }) : `rookstride-${login ?? review.login}.${pairProfileExtension(format)}`;
        if (login && (toBundle || target !== "native" || password !== undefined)) {
          const file = await readPairFile(response, signal);
          if (!file) return;
          const name = `rookstride-${login.replace(/[^A-Za-z0-9_-]/g, "_")}.${pairProfileExtension(format)}`;
          const profile: BundleProfile = { content: await file.text(), format, name, login, address: review.entry.address };
          if (signal.aborted) return;
          if (toBundle) { onBundleProfile?.(profile); return; }
          if (target === "signIn") {
            if (!profileShare.showSignIn(profile, filename, password)) setNotice(copy.workspace.managedPasswordUnavailable);
            return;
          }
          const output = deviceExport(profile, filename, target, password);
          if (!output) { setNotice(copy.workspace.managedPasswordUnavailable); return; }
          if (target === "share" || target === "shareManaged") profileShare.prepare({ ...profile, content: output.content }, output.filename);
          else if (target === "copy") {
            try { await navigator.clipboard.writeText(output.content); }
            catch { setNotice(copy.workspace.clipboardUnavailable); return; }
            setNotice(copy.workspace.configurationCopied);
          } else {
            downloadWorkspaceFile(output.content, output.filename, "application/octet-stream");
            setNotice(text.downloading);
          }
          return;
        }
        if (await savePairFile(response, filename, signal))
          setNotice(text.downloading);
      },
      text.downloadFailed,
    );
  }

  function close(continueNow = false, afterClose?: () => void) {
    void perform(
      "close",
      async (signal) => {
        if (progress.state !== "expired") {
          const response = await sendPair(
            { action: "pairClose" },
            session,
            signal,
          );
          if (!response.ok && response.status !== 401) {
            setNotice(text.closeFailed);
            return;
          }
        }
        setSession("");
        if (!practice) clearPairReplacement();
        setRecoverySetup(undefined);
        setServerRecords(null);
        setFileLabel("");
        setReview(null);
        setApproval(undefined);
        setProgress({ state: "reviewed" });
        if (progress.state === "removed" && progress.reconfigure && serverRecords && onProtocolHandoff) {
          onProtocolHandoff({ label: savedSetup?.label || fileLabel.trim() || serverRecords.entry.address,
            entry: { server: serverRecords.entry }, exit: { server: serverRecords.exit } }, continueNow);
        } else { onCloseOwnerSetup?.(); afterClose?.(); }
      },
      text.closeFailed,
    );
  }

  function finishRebuild() {
    void perform(
      "close",
      async (signal) => {
        if (session) {
          const response = await sendPair(
            { action: "pairClose" },
            session,
            signal,
          );
          if (!response.ok && response.status !== 401)
            throw new Error("close rebuild");
        }
        if (signal.aborted) return;
        setSession("");
        if (!practice) clearPairReplacement();
        setRecoverySetup(undefined);
        setServerRecords(null);
        setFileLabel("");
        setReview(null);
        setApproval(undefined);
        setProgress({ state: "reviewed" });
        setRebuildState("idle");
        setReconnectEpoch(0);
        resetRebuildView((current) => current + 1);
      },
      text.closeFailed,
    );
  }

  const stage = progress.stage as keyof typeof text.stages | undefined;
  const stageKeys = ["preflight", "exit-bootstrap", "exit-dns", "entry-bootstrap", "exit-configure",
    "entry-configure", "verify", "activate", "health"] as const;
  const stageNames = stageKeys.map((id) => {
    if (id === "exit-bootstrap" && review?.exitProtocol)
      return formatMessage(text.mixedExitBootstrap, { protocol: text.protocols[review.exitProtocol] });
    if (id === "entry-bootstrap" && review?.entryProtocol)
      return formatMessage(text.mixedEntryBootstrap, { protocol: text.protocols[review.entryProtocol] });
    return text.stages[id];
  });
  const stageIndex = Math.max(0, stage ? stageKeys.indexOf(stage) : 0);
  const installed = Boolean(review && progress.state === "installed" && !rebuildActive);
  const step: WorkspaceStep = installed ? destination
    : progress.state === "installing" ? "installation"
    : review || (checked && reviewingSetup) ? "review" : checked ? "protocol" : "access";
  const otherRole = catalogRole === "entry" ? "exit" : "entry";
  function choicesFor(role: Role): Method[] {
    if (canChooseBothProtocols) return methods;
    if (role === "exit" && canChooseExit) return methods.filter((method) => method === "awg" || hostedPairExits.includes(method));
    return ["awg"];
  }
  function continueCatalog() {
    if (!methodsByRole[catalogRole]) return;
    if (!methodsByRole[otherRole]) {
      setCatalogRole(otherRole);
      requestAnimationFrame(() => focusWorkspaceStep(protocolHeading.current));
    } else {
      setReviewingSetup(true);
      requestAnimationFrame(() => focusWorkspaceStep(profileDetails.current));
    }
  }
  const showOverview = !beta || destination === "manage" && area === "overview";
  const showAccounts = !beta || destination === "connect" || area === "accounts";
  const showMaintenance = !beta || destination === "manage" && area === "maintenance";
  const closeButton = (
    <button
      className="button secondary"
      type="button"
      onClick={() => close()}
      disabled={busy !== null}
    >
      {beta && installed && onCloseOwnerSetup ? copy.workspace.workspaceBack : copy.live.close}
    </button>
  );
  if (recoveryOpen && !rehydrating) return <WorkerQueueContext.Provider value={queueStatus}>
    <section className={styles.workspace}>
      <PairMemberRecovery setup={recoverySetup ?? savedSetup} initialRole={recoveryRole} sampleCandidate={simulation?.currentCandidate}
        assistantInvite={hostedAssistant && hosted && beta && !practice ? invite : undefined}
        releaseManagement={review && !recoveryView && session ? async signal => {
          const response = await sendPair({ action: "pairClose" }, session, signal);
          if (signal.aborted) return false;
          if (!response.ok && response.status !== 401) { setNotice(text.closeFailed); return false; }
          if (!practice) clearPairReplacement();
          setSession(""); setReview(null); setApproval(undefined);
          return true;
        } : undefined} view={recoveryView} session={session}
        setView={setRecoveryView} setSession={setSession} send={sendPair} notify={setNotice} busy={busy !== null}
        onPasswordVerified={onPasswordVerified} run={(work) => void perform("manage", work, copy.gateway.pairReplacementUnavailable)}
        accepted={async (signal) => {
          const response = await sendPair({ action: "pairStatus" }, session, signal);
          const result = await response.json();
          const records = readPairRecords(result.servers);
          if (!response.ok || result.state !== "installed" || !records) throw new Error("Recovery status");
          setReview(result.pair);
          setServerRecords(records);
          setProgress({ state: "installed" });
          openDestination("manage");
          setRecoveryOpen(false);
          setRecoveryView(undefined);
          onSaveOwnerSetup?.({ label: recoverySetup?.label ?? savedSetup?.label ?? records.entry.address, entry: { server: records.entry }, exit: { server: records.exit } });
          setNotice(text.missingMember.finished);
        }}
        cancel={() => {
          if (!session || review && !recoveryView) { setRecoveryOpen(false); return; }
          void perform("close", async (signal) => {
            if (!(await sendPair({ action: "pairClose" }, session, signal)).ok) throw new Error("Session close");
            setRecoveryOpen(false); setRecoveryView(undefined); setSession("");
          }, text.closeFailed);
        }} />
      <p className={styles.notice} role="status">{notice}</p>
    </section>
  </WorkerQueueContext.Provider>;
  if (renewedAccess) return <section className={styles.workspace}>
    <VerifiedOwnerAccess access={renewedAccess} manage={installed} onSaved={onSaveOwnerSetup} proceed={() => setRenewedAccess(undefined)} />
  </section>;
  const initialAccess = !rehydrating && !session && !checked && !review && !recoveryOpen && !rebuildActive && !reconnecting;
  const content = (
    <section className={`${styles.workspace} ${styles.pairWorkspace} ${beta ? styles.guidedWorkspace : ""}`} aria-label={text.title}>
      {beta && <WorkspaceGuide opening={manageExisting} step={step} installed={installed} open={openDestination} title={installed ? undefined : manageExisting ? copy.studio.accessProgress : copy.workspace.pairSetup} />}
      <div className={beta ? styles.guideMain : undefined}>
      {hostKeyDialog}
      {passwordRenewal.dialog}
      {!accessOptions && changeSetupType && !busy && initialAccess && (
        <button type="button" className={`button secondary ${styles.setupBack}`} onClick={changeSetupType}>
          <Icon name="back" />
          {backLabel ?? copy.hosted.backToSetup}
        </button>
      )}
      {initialAccess && accessOptions && <fieldset disabled={busy !== null}>{accessOptions}</fieldset>}
      {(!initialAccess || !accessOptions) && <div className={beta && installed ? styles.workspaceTitle : undefined}>
        <div>
        {beta && installed && <p className={studio.setupKind}>{formatMessage(copy.studio.kind, { type: copy.hosted.double, section: copy.workspace.steps[destination] })}</p>}
        <h2 ref={setupHeading} tabIndex={-1}>
          {beta && installed ? savedSetup?.label || fixedSetup?.label || fileLabel.trim() || review?.entry.address || copy.workspace.steps[destination]
            : beta && progress.state === "installing" ? copy.workspace.installationTitle
            : manageExisting ? copy.hosted.reopenPair : text.title}
        </h2>
      </div>
      </div>}
      {beta && installed && destination === "manage" && (
        <ManagementNav areas={["overview", "protocols", "accounts", "dns", "usage", "maintenance"]} current={area} open={setArea} />
      )}
      {beta && installed && destination === "connect" && <p>{practice ? copy.practicePair.profileIntro : copy.workspace.profileIntro}</p>}
      {!installed && !review && !checked && !recoveryOpen && <>
        <p>{manageExisting ? detectedPair ? copy.hosted.reopenPairIntro : copy.studio.enterBoth : text.intro}</p>
        {beta && !manageExisting && <p>{copy.workspace.providerPairDetails}</p>}
      </>}
      {!rehydrating && !review && resumeReceipt && <SavedOperationStatus receipt={resumeReceipt} />}
      {rehydrating && <p role="status">{copy.live.restoring}</p>}
      {beta && !practice && !fixedSetup && (savedSetup?.exit || manageExisting || resumeSession) && !session && !review && !recoveryOpen && !rehydrating && (
        <button type="button" className="button secondary" disabled={busy !== null} onClick={() => { setRecoveryRole(undefined); setRecoveryOpen(true); }}>
          {savedSetup?.exit ? text.missingMember.open : text.missingMember.resume}
        </button>
      )}

      {!rehydrating && !recoveryOpen && ((!review && !rebuildActive) || reconnecting) && (
        <form ref={connectionForm} method="post" onSubmit={check} autoComplete="off" hidden={Boolean(checked)}>
          {reconnecting && <p>{text.rebuild.reconnectIntro}</p>}
          {fixedSetup && <p>{text.reconfigure.pinned}</p>}

          <div className={styles.pairServers}>
            {roles.map((role) => (
              <Fragment key={role}>
                <fieldset className={styles.pairServer} disabled={!ready || busy !== null}>
                  <legend>{text[role]}</legend>
                  {simulation ? <SamplePairServer server={simulation.servers[role]} prefix={role + "-"} /> : fixedSetup?.[role] ? <>
                    <p><bdi>{fixedSetup[role]!.server.sshUser ?? "root"}@{fixedSetup[role]!.server.address}:{fixedSetup[role]!.server.sshPort}</bdi><br />
                      <bdi>{fixedSetup[role]!.server.fingerprint}</bdi></p>
                    <PasswordField key={passwordEpoch} label={formatMessage(text.missingMember.password, { role: text[role] })}
                      name={role + "-password"} defaultValue={fixedSetup[role]!.password} required autoComplete="off" maxLength={512} />
                  </> : <ServerConnectionFields
                    prefix={role + "-"}
                    allowEcdsa
                    allowDiscovery={canDiscover}
                    passwordEpoch={passwordEpoch}
                  />}
                </fieldset>
                {role === "entry" && canSwapServers && !simulation && !fixedSetup && !reconnecting && !detectedPair && (
                  <button
                    type="button"
                    className={`button secondary ${styles.pairSwap}`}
                    disabled={!ready || busy !== null}
                    onClick={swapServers}
                  >
                    <span aria-hidden="true">⇄</span> {text.swap}
                  </button>
                )}
              </Fragment>
            ))}
          </div>
          {!hosted && !reconnecting && <p>{text.relayHint}</p>}
          <div className="button-row">
            {reconnecting ? (
              <>
                <button
                  className="button primary"
                  type="submit"
                  disabled={!ready || busy !== null}
                >
                  {text.rebuild.reconnectSubmit}
                </button>
                <button
                  className="button secondary"
                  type="button"
                  onClick={() => setReconnecting("")}
                  disabled={busy !== null}
                >
                  {text.management.cancel}
                </button>
              </>
            ) : (
              <>
                {!manageExisting && <button
                  className="button primary"
                  type="submit"
                  disabled={!ready || busy !== null}
                >
                  {busy === "inspect" && !waitingForWorker ? text.checking : text.inspect}
                </button>}
                {(manageExisting || !beta) && <button
                  className={`button ${manageExisting ? "primary" : "secondary"}`}
                  type="submit"
                  value="adopt"
                  disabled={!ready || busy !== null}
                >
                  {busy === "adopt" && !waitingForWorker ? text.checking : text.adopt}
                </button>}
              </>
            )}
          </div>
          {manageExisting && !simulation && !reconnecting && !fixedSetup && <details className={styles.scenario}>
            <summary>{copy.studio.previousRecords}</summary>
            <fieldset disabled={!ready || busy !== null}>
              {beta && <SavedServerRecordInput form={connectionForm} pair allowEcdsa label={copy.hosted.connectionRecord.openPairEncrypted}
                onImport={() => resetPasswordVisibility((previous) => previous + 1)} />}
              {roles.map(role => <SavedServerRecordInput key={role} form={connectionForm} prefix={role + "-"} allowEcdsa
                label={formatMessage(copy.hosted.pairRecord, { role: text[role] })}
                onImport={() => resetPasswordVisibility((previous) => previous + 1)} />)}
            </fieldset>
          </details>}
          <WorkerQueueStatus actions={["renewSshPassword", "discoverHostKey", "pairInspect", "pairAdopt", "pairRebuildReconnect"]} />
        </form>
      )}
      {checked && inspection && (
        <form method="post" onSubmit={reviewProtocols} autoComplete="off">
          {beta ? !reviewingSetup ? <>
            <h3 ref={protocolHeading} tabIndex={-1}>
              {catalogRole === "entry" ? copy.workspace.chooseForEntry : copy.workspace.chooseForExit}
            </h3>
            <p>{catalogRole === "entry" ? text.entryProtocolHint : text.exitProtocolHint}</p>
            <div className={guidedStyles.roleTabs} role="group" aria-label={text.protocolStep}>
              {roles.map((role) => <button type="button" key={role} aria-pressed={catalogRole === role}
                onClick={() => setCatalogRole(role)}>{role === "entry" ? text.entryProtocol : text.exitProtocol}</button>)}
            </div>
            <div className={guidedStyles.selection}>
              <div><small>{formatMessage(copy.workspace.selectedFor, { role: text[catalogRole] })}</small>
                <strong>{methodsByRole[catalogRole] ? singleVpnCatalog[methodsByRole[catalogRole]].name : copy.workspace.chooseBelow}</strong></div>
              <button type="button" className="button primary" disabled={busy !== null || !methodsByRole[catalogRole]}
                onClick={continueCatalog}>
                {methodsByRole[otherRole] ? copy.workspace.continueSetup : otherRole === "exit" ? copy.workspace.continueToExit : copy.workspace.continueToEntry}
                <Icon name="arrow" />
              </button>
            </div>
            <fieldset disabled={busy !== null}>
              <ProtocolGrid key={catalogRole} label={catalogRole === "entry" ? text.entryProtocol : text.exitProtocol}
                name={catalogRole + "Protocol"} chosen={methodsByRole[catalogRole]} methods={choicesFor(catalogRole)}
                display={(method) => singleVpnCatalog[method].name}
                onChoose={(method) => setMethodsByRole((previous) => ({ ...previous, [catalogRole]: method }))} />
            </fieldset>
          </> : <>
            <h3 ref={profileDetails} tabIndex={-1}>{copy.workspace.steps.review}</h3>
            <label>{copy.workspace.setupName}
              <input value={fileLabel} maxLength={48} placeholder={checked.addresses.entry}
                disabled={busy !== null} onChange={(event) => setFileLabel(event.target.value)} />
            </label>
            <dl className={guidedStyles.reviewRows}>
              {roles.map((role) => <div key={role}>
                <dt>{text[role]}<small><bdi>{checked.addresses[role]}</bdi></small></dt>
                <dd>{singleVpnCatalog[methodsByRole[role] ?? "awg"].name}</dd>
              </div>)}
            </dl>
            <button type="button" className="button secondary" disabled={busy !== null} onClick={() => {
              setReviewingSetup(false);
              requestAnimationFrame(() => focusWorkspaceStep(protocolHeading.current));
            }}><Icon name="pencil" />{copy.workspace.editProtocols}</button>
          </> : <>
            <h3 ref={protocolHeading} tabIndex={-1}>{text.protocolStep}</h3>
            <p>{text.protocolIntro}</p>
            <div className={styles.pairServers}>
              {roles.map((role) => {
                const protocol = methodsByRole[role] ?? "awg";
                const choices = choicesFor(role);
                const label = role === "entry" ? text.entryProtocol : text.exitProtocol;
                return (
                  <fieldset key={role} className={`${styles.pairServer} ${styles.protocolCard}`} disabled={busy !== null}>
                    <legend>{text[role]}</legend>
                    <p className={styles.checkedServer}><bdi>{checked.addresses[role]}</bdi> · {inspection[role].os}</p>
                    {choices.length > 1 ? <label>{label}
                      <select name={role + "Protocol"} value={protocol} onChange={(event) => {
                        const value = event.currentTarget.value as Method;
                        setMethodsByRole((previous) => ({ ...previous, [role]: value }));
                      }}>
                        {choices.map((method) => <option key={method} value={method}>{text.protocols[method]}</option>)}
                      </select>
                    </label> : <p><strong>{label}</strong><br />{text.protocols[protocol]}</p>}
                  <p className={styles.protocolHint}>
                    {role === "entry" ? text.entryProtocolHint : text.exitProtocolHint}
                  </p>
                  <p aria-live="polite">{text.protocolSummaries[protocol]}</p>
                  <details className={styles.scenario}>
                    <summary>{text.protocolLearn}</summary>
                    <p>{text.protocolDetails[protocol]}</p>
                  </details>
                </fieldset>
              );
            })}
            </div>
          </>}
          {(!beta || reviewingSetup) && <>
          <label>
            {beta ? copy.workspace.adminLogin : text.login}
            <input name="login" defaultValue={beta ? "admin" : undefined} maxLength={48} required autoCapitalize="none" spellCheck={false} disabled={busy !== null} />
            <span>{text.loginHint}</span>
          </label>
          <div className="button-row">
            <button className="button primary" type="submit" disabled={busy !== null}>
              {busy === "review" ? text.checking : text.review}
            </button>
          </div>
          </>}
          <button className="button quiet" type="button" disabled={busy !== null}
            onClick={() => void perform("close", async (signal) => {
              if (!await forgetCheck(checked.session, signal)) throw new Error("close check");
            }, text.closeFailed)}>{text.editServers}</button>
          <WorkerQueueStatus actions={["pairReview"]} />
        </form>
      )}
      {inspection && !checked && (
        <section aria-label={text.result} role="status">
          <h3>{text.result}</h3>
          <ul className={styles.plan}>
            {roles.map((role) => (
              <li key={role}>
                <strong>{text[role]}</strong> ·{" "}
                {inspection[role].os && <>{inspection[role].os} · </>}
                {text.states[inspection[role].state]}
              </li>
            ))}
          </ul>
          {roles.some((role) => inspection[role].state === "occupied") && <p>{fixedSetup ? text.reconfigure.occupied : text.existingPairHint}</p>}
        </section>
      )}
      {review && !rebuildActive && (
        <section hidden={beta && installed && !showOverview}
          className={styles.guests}
          aria-label={
            progress.state === "reviewed" ? text.plan : text.pairDetails
          }
        >
          <h3 ref={reviewHeading} tabIndex={-1}>
            {progress.state === "reviewed" ? text.plan : text.pairDetails}
          </h3>
          <ul className={styles.plan}>
            {roles.map((role) => (
              <li key={role}>
                <strong>{text[role]}</strong> ·{" "}
                <bdi>{review[role].address}</bdi> · {review[role].os} ·{" "}
                {
                  text.protocols[
                    role === "exit" ? (review.exitProtocol ?? "awg") : (review.entryProtocol ?? "awg")
                  ]
                }
              </li>
            ))}
            <li>
              <strong>{beta ? copy.workspace.admin : text.login}</strong> · <bdi>{review.login}</bdi>
            </li>
          </ul>
          {progress.state === "reviewed" && (beta || busy !== "apply") && (
            <form onSubmit={install}>
              <p>
                {review.entryProtocol || review.exitProtocol
                  ? formatMessage(text.mixedInstallPlan, { entry: text.protocols[review.entryProtocol ?? "awg"], exit: text.protocols[review.exitProtocol ?? "awg"] })
                  : text.installPlan}
              </p>
              {review.entryProtocol === "ikev2" && (
                <PasswordField label={text.vpnPassword} name="vpnPassword" autoComplete="new-password"
                  required maxLength={127} disabled={busy !== null} generate />
              )}
              <label className={styles.check}>
                <input
                  type="checkbox"
                  name="confirmed"
                  required
                  disabled={busy !== null}
                />
                {text.confirm}
              </label>
              <div className="button-row">
                <button
                  className="button primary"
                  type="submit"
                  disabled={busy !== null}
                >
                  {text.install}
                </button>
                {closeButton}
              </div>
              {hosted && beta && hostedAssistant && !practice && session && approval &&
                <AssistantSetupAccess key={approval} invite={invite} session={session} mode="pair" review={approval}
                  label={[review.entry.address, review.exit.address].join(" → ")} needsPassword={review.entryProtocol === "ikev2"}
                  disabled={busy !== null} />}
              <WorkerQueueStatus actions={["pairApply"]} />
            </form>
          )}
          {beta && progress.state === "installing" ? (
            <InstallationProgress kind="pair" stages={stageNames} current={stageIndex}
              advanceDemo={simulation ? async finish => {
                setProgress(await pairProgress(simulation.advanceInstall({ from: stageIndex, finish })));
              } : undefined} />
          ) : !beta && (busy === "apply" || busy === "remove") ? (
            <p className={styles.notice} role="status">
              {busy === "remove" ? text.progress.removing : text.starting}
            </p>
          ) : (
            progress.state !== "reviewed" && (
              <p className={styles.notice} role="status">
                {progress.state === "installing" &&
                stage &&
                Object.hasOwn(text.stages, stage)
                  ? stage === "exit-bootstrap" && review.exitProtocol
                    ? formatMessage(text.mixedExitBootstrap, { protocol: text.protocols[review.exitProtocol] })
                    : stage === "entry-bootstrap" && review.entryProtocol
                      ? formatMessage(text.mixedEntryBootstrap, { protocol: text.protocols[review.entryProtocol] })
                      : text.stages[stage]
                  : text.progress[progress.state]}
              </p>
            )
          )}
          {progress.state === "unavailable" && (
            <div className="button-row">
              <button
                className="button secondary"
                type="button"
                onClick={refresh}
                disabled={busy !== null}
              >
                {text.checkStatus}
              </button>
            </div>
          )}
          {lastReceipt && ["unavailable", "expired"].includes(progress.state) && <SavedOperationStatus receipt={lastReceipt} />}
          {(!beta && progress.state === "installed" ||
            progress.state === "expired" ||
            progress.state === "removed") && (
            <div className="button-row">
              {progress.state === "installed" && !beta && (
                <button
                  className="button primary"
                  type="button"
                  onClick={() => download()}
                  disabled={busy !== null}
                >
                  {review.entryProtocol ? text.downloadProfile : text.download}
                </button>
              )}
              {progress.state === "removed" && progress.reconfigure && serverRecords && onProtocolHandoff ? <>
                <p>{text.reconfigure.ready}</p>
                <button className="button primary" type="button" disabled={busy !== null} onClick={() => close(true)}>{text.reconfigure.continue}</button>
                <button className="button secondary" type="button" disabled={busy !== null} onClick={() => close()}>{text.reconfigure.later}</button>
              </> : closeButton}
            </div>
          )}
          <WorkerQueueStatus actions={["pairProfile"]} intent="owner" />
        </section>
      )}
      {showOverview && hostedAssistant && hosted && session && progress.state === "installed" && !rebuildActive && (
        <HostedAssistantAccess key={session + (review?.entry.address ?? "") + (review?.exit.address ?? "")} invite={invite}
          session={session} mode="pair" method={review?.entryProtocol ?? "awg"}
          setupLabel={review ? [review.entry.address, review.exit.address].join(" → ") : copy.hosted.double} />
      )}
      {beta && review && installed && destination === "manage" && (area === "protocols" || area === "maintenance" || area === "overview") &&
        <section><h3>{area === "protocols" ? copy.studio.roleInventory : area === "maintenance" ? copy.studio.roleMaintenance : copy.studio.roleRoute}</h3>
          <div className={studio.roleCards}>{roles.map(role => <div className={studio.roleCard} key={role}>
            <strong>{copy.studio.role[role]}</strong>
            <bdi>{review[role].address}</bdi><small>{text.protocols[(role === "entry" ? review.entryProtocol : review.exitProtocol) ?? "awg"]}</small>
          </div>)}</div>
        </section>}
      {beta && installed && destination === "manage" && !rebuildActive && (area === "dns" || area === "usage") && (
        <PairObservations key={session + area} area={area} busy={busy !== null} post={managementRequest}
          run={(work, fallback) => void perform("manage", work, fallback)} />
      )}
      {review && progress.state === "installed" && !rebuildActive && (
        <PairManagement
          key={session}
          owner={review.login}
          runtimeTools={beta && !rebuildActive && <PairRuntimeInfo key={session} busy={busy !== null}
            post={managementRequest} run={(work, fallback) => void perform("manage", work, fallback)} />}
          retainedAddresses={{ entry: review.entry.address, exit: review.exit.address }}
          sampleCandidate={simulation?.currentCandidate}
          recoverMissing={beta && serverRecords && review.memberReplacement ? role => {
            setRecoveryRole(role); setRecoverySetup({ label: savedSetup?.label || fileLabel.trim() || serverRecords.entry.address,
              entry: { server: serverRecords.entry }, exit: { server: serverRecords.exit } }); setNotice(""); setRecoveryOpen(true);
          } : undefined}
          resumeReplacementSession={beta && !practice ? session : undefined}
          refreshAfterRemoval={refresh}
          assistantInvite={hostedAssistant && hosted && beta && !practice ? invite : undefined}
          showProtocols={beta && destination === "manage" && area === "protocols"}
          reportProtocols={beta && !practice ? { entry: review.entryProtocol ?? "awg", exit: review.exitProtocol ?? "awg" } : undefined}
          guided={beta}
          canReconfigure={Boolean(beta && serverRecords && onProtocolHandoff)}
          showOverview={showOverview}
          showAccounts={showAccounts}
          showMaintenance={showMaintenance}
          connectGuide={connectGuide}
          connectOnly={beta && destination === "connect"}
          passwordForGuest={review.entryProtocol === "ikev2"}
          busy={busy !== null}
          post={managementRequest}
          onPasswordVerified={onPasswordVerified}
          discoverReplacement={review.exitReplacementReview === true && (simulation || canDiscover)
            ? (body, signal) => sendPair(body, undefined, signal)
            : undefined}
          memberReplacement={review.memberReplacement === true}
          updateMember={(role, member) => {
            setReview((previous) => previous && { ...previous, [role]: member });
            setServerRecords(null);
            if (beta) void sendPair({ action: "pairStatus" }, session)
              .then(async (response) => {
                if (response.ok) setServerRecords(readPairRecords((await response.json()).servers));
              }).catch(() => {});
          }}
          run={(work, fallback) => void perform("manage", work, fallback)}
          download={download}
          exportDevice={beta && !practice ? (login, target, password) => download(login, false, target, password) : undefined}
          addToBundle={onBundleProfile && ((login) => download(login, true))}
          remove={(token, confirmation) =>
            changePair("remove", {
              action: "pairRemoveApply",
              review: token,
              confirmation,
            })
          }
          notify={setNotice}
        />
      )}
      {beta && installed && destination === "connect" && <div className={styles.continueToManage}>
        <button type="button" className="button secondary" disabled={busy !== null} onClick={() => openDestination("manage")}>
          {copy.workspace.manageAction}
        </button>
      </div>}
      {beta && installed && (showOverview || showAccounts) && (
        <DownloadNames label={fileLabel} change={setFileLabel} />
      )}
      {beta && !practice && installed && (showOverview || showMaintenance) && serverRecords && (onSaveOwnerSetup ? (
        <SaveOwnerWorkspace compact setups={[{
          label: fileLabel.trim() || savedSetup?.label || serverRecords.entry.address,
          entry: { server: serverRecords.entry },
          exit: { server: serverRecords.exit },
        }]} onSaved={(records) => records.forEach(onSaveOwnerSetup)} />
      ) : (
        <ServerRecordPanel pair>
          <EncryptedServerRecordDownload server={serverRecords.entry} exitServer={serverRecords.exit} disabled={busy !== null}
            filename="rookstride-double-vpn-owner-access.rookaccess" save={async (file, name) => {
              if (!await savePairFile(new Response(file), name, new AbortController().signal)) throw new Error("server record");
            }} />
          <div className="button-row">
            {roles.map((role) => (
              <button key={role} className="button secondary" type="button" disabled={busy !== null} onClick={() => void saveServer(role)}>
                <Icon name="download" />{formatMessage(copy.hosted.savePairRecord, { role: text[role] })}
              </button>
            ))}
          </div>
          {roles.map((role) => (
            <EncryptedServerRecordDownload key={role} role={text[role]} server={serverRecords[role]} disabled={busy !== null}
              filename={serverDownloadFilename({ ...serverRecords[role], role, label: fileLabel, encrypted: true })}
              save={async (file, name) => {
                if (!await savePairFile(new Response(file), name, new AbortController().signal)) throw new Error("server record");
              }} />
          ))}
        </ServerRecordPanel>
      ))}
      {beta && installed && showMaintenance && <div className={styles.maintenanceFooter}>{closeButton}</div>}
      {hosted &&
        (!installed || showMaintenance) &&
        pairRebuild &&
        !checked &&
        (!review || progress.state === "installed" || rebuildActive) && (
          <PairRebuild
            key={rebuildView}
            assistant={hostedAssistant && hosted && !practice && session && review ?
              { invite, session, label: review.entry.address + " → " + review.exit.address } : undefined}
            installed={Boolean(review && progress.state === "installed")}
            installedEntryProtocol={review?.entryProtocol}
            installedExitProtocol={review?.exitProtocol}
            hasSession={Boolean(session)}
            busy={busy !== null || Boolean(reconnecting)}
            reconnectEpoch={reconnectEpoch}
            post={postRebuild}
            run={(work, fallback) => void perform("rebuild", work, fallback)}
            onState={setRebuildState}
            reconnect={setReconnecting}
            finish={finishRebuild}
          />
        )}
      <p className={styles.notice} role="status">
        {notice}
      </p>
      {beta && diagnosis && <SupportReport report={diagnosis} />}
      </div>
    </section>
  );
  return <WorkerQueueContext.Provider value={queueStatus}>{content}{profileShare.dialog}</WorkerQueueContext.Provider>;
}
