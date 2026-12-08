"use client";

import type { WorkspaceNavigationGuard } from "./workspace-guide-slot";

import {
  useEffect,
  useRef,
  useState,
  type ChangeEvent,
  type FormEvent,
  type ReactNode,
} from "react";
import {
  profileDownloadFilename,
  readServerRecord,
  serverDownloadFilename,
  readUbuntuRecovery,
  singleProtocolCatalog,
  singleVpnCatalog,
  validLogin,
  validVpnPassword,
  webSupportReport,
} from "@/lib/gateway-input.mjs";
import type { OwnerSetup } from "@/lib/browser-record-file";
import { deviceExport, type BundleProfile, type DeviceExportTarget } from "@/lib/connection-bundle";
import { downloadWorkspaceFile, SaveOwnerWorkspace, useProfileShare, SupportReport } from "./owner-workspace";
import { DownloadNames, InstallationProgress, ManagementNav, ProtocolGrid, ProtocolInformation, ServerRecordPanel, WorkspaceGuide, type DeviceDownload, type ManagementArea, type WorkspaceStep } from "./guided-workspace";
import { ServerGuests } from "./server-guests";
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
import { ScopedAdministratorStatus } from "./scoped-administrator-status";
import { HostedAssistantAccess } from "./hosted-assistant-access";
import { AssistantSetupAccess } from "./assistant-setup-access";
import {
  LifecycleTools,
  ProtocolTools,
  ServerTools,
  type SingleMethod,
} from "./server-tools";
import {
  UbuntuRecoveryTools,
  UbuntuReinstallTools,
  type UbuntuRecoveryRecord,
} from "./ubuntu-tools";
import guidedStyles from "./guided-details.module.css";
import { focusWorkspaceStep, showWorkspaceDetails } from "./gateway-frame";
import { Icon } from "./icons";
import { RookCharacter } from "./rook-character";
import { useMessages } from "@/i18n/client";
import { formatMessage } from "@/i18n/format";
import { gatewayMessage } from "@/lib/gateway-messages";
import { forgetReceipt, hostedRequestHeaders, rememberWorkspace, savedReceipt, type OperationReceipt } from "@/lib/hosted-admission-client";
import { SavedOperationStatus, useWorkerQueue, WorkerQueueCancelled, WorkerQueueContext, WorkerQueueStatus } from "./worker-queue";
import {
  createPracticeGateway,
  practiceProfile,
  practiceProgressStages,
} from "@/lib/practice-gateway";
import { previewAddress } from "@/lib/preview.mjs";
import type { manage } from "@/i18n/en/manage";
import { useSshPasswordRenewal, VerifiedOwnerAccess, type RenewedAccess, type RenewedPassword } from "./ssh-password-renewal";
import studio from "./workspace-access.module.css";
import styles from "./server-setup.module.css";

const sessionKey = "rookstride.gateway.session";
const ubuntuRecoveryKey = "rookstride.gateway.ubuntu-recovery";
const sampleOwner = "demo-owner";

const serverStates = [
  "ready",
  "occupied",
  "unsupported",
  "running",
  "removing",
  "installed",
  "removed",
  "protocolRunning",
  "protocolInstalled",
  "protocolFailed",
  "ubuntuReinstalling",
  "failed",
  "indeterminate",
] as const;
type ServerState = (typeof serverStates)[number];
type SetupMethod = keyof typeof singleVpnCatalog;
const fullCatalog = Object.keys(singleVpnCatalog) as SetupMethod[];
type View = {
  state: ServerState | "restoring" | "unavailable";
  messageKey?: string;
  os?: string;
  address?: string;
  connection?: ReturnType<typeof readServerRecord>;
  method?: SingleMethod;
  replacementMethod?: SetupMethod;
  availableMethods?: SingleMethod[];
  installedMethods?: SetupMethod[];
  sideBySideIke?: boolean;
  scopedAdministration?: boolean;
  progress?: number;
  reviewedIkeReuse?: boolean;
  installStage?: number;
};
function isSingleMethod(value: unknown): value is SingleMethod {
  return (
    typeof value === "string" && Object.hasOwn(singleProtocolCatalog, value)
  );
}

function readView(
  body: Record<string, unknown>,
  text: typeof manage.live,
): View {
  if (!serverStates.some((state) => state === body.state)) {
    throw new Error(text.notices.unexpectedState);
  }
  return {
    state: body.state as ServerState,
    messageKey:
      typeof body.messageKey === "string" ? body.messageKey : undefined,
    address: typeof body.address === "string" ? body.address : undefined,
    os: typeof body.os === "string" ? body.os : undefined,
    connection: readServerRecord(body.connection),
    method: isSingleMethod(body.method) ? body.method : undefined,
    replacementMethod: body.replacementMethod === "ikev2" || isSingleMethod(body.replacementMethod)
      ? body.replacementMethod : undefined,
    availableMethods: Array.isArray(body.availableMethods)
      ? body.availableMethods.filter(isSingleMethod)
      : undefined,
    installedMethods: Array.isArray(body.installedMethods)
      ? body.installedMethods.filter((method): method is SetupMethod => method === "ikev2" || isSingleMethod(method))
      : undefined,
    sideBySideIke: body.sideBySideIke === true,
    scopedAdministration: body.scopedAdministration === true,
    reviewedIkeReuse: body.reviewedIkeReuse === true,
    installStage: typeof body.installStage === "number" && Number.isInteger(body.installStage) &&
      body.installStage >= 1 && body.installStage <= (body.state === "running" ? 2 : 7) ? body.installStage : undefined,
    progress: typeof body.progress === "number" ? body.progress : undefined,
  };
}

function headers(
  token: string,
  post = false,
  invite?: string,
): Record<string, string> {
  return {
    ...(post ? { "Content-Type": "application/json" } : {}),
    ...(token ? { Authorization: `Bearer ${token}` } : {}),
    ...hostedRequestHeaders(invite),
  };
}

async function responseBody(
  response: Response,
  text: typeof manage.live,
): Promise<Record<string, unknown>> {
  const data: unknown = await response.json().catch(() => null);
  if (!data || typeof data !== "object" || Array.isArray(data)) {
    throw new Error(text.notices.unreadable);
  }
  return data as Record<string, unknown>;
}

export function ServerSetup({
  invite,
  practice = false,
  practiceGateway,
  hostedReinstall = false,
  hostedEcdsa = false,
  hostedDiscovery = false,
  hostedAssistant = false,
  changeSetupType,
  backLabel,
  accessOptions,
  initialRecovery = false,
  onNavigationLockChange,
  manageExisting = false,
  onPairDetected,
  onOpenPairRecord,
  resumeSession,
  resumeReceipt,
  connectionStarted,
  savedSetup,
  onSaveOwnerSetup,
  onPasswordVerified,
  onCloseOwnerSetup,
  onRecoveryFinished,
  onBundleProfile,
  connectGuide = "/connect",
}: {
  invite?: string;
  practice?: boolean;
  practiceGateway?: ReturnType<typeof createPracticeGateway>;
  hostedReinstall?: boolean;
  hostedEcdsa?: boolean;
  hostedDiscovery?: boolean;
  hostedAssistant?: boolean;
  changeSetupType?: () => void;
  backLabel?: string;
  accessOptions?: ReactNode;
  initialRecovery?: boolean;
  onNavigationLockChange?: WorkspaceNavigationGuard;
  manageExisting?: boolean;
  onPairDetected?: (pair: DetectedPair, password: string) => void;
  onOpenPairRecord?: () => void;
  resumeSession?: string;
  resumeReceipt?: OperationReceipt;
  connectionStarted?: () => void;
  savedSetup?: OwnerSetup;
  onSaveOwnerSetup?: (setup: OwnerSetup) => void;
  onPasswordVerified?: RenewedPassword;
  onCloseOwnerSetup?: () => void;
  onRecoveryFinished?: () => void;
  onBundleProfile?: (profile: BundleProfile) => void;
  connectGuide?: string;
}) {
  const hosted = invite !== undefined;
  const beta = invite === "";
  const api = hosted ? "/vpn/api" : "/api/gateway";
  const canReinstall = !hosted || hostedReinstall;
  const canDiscover = !hosted || hostedDiscovery;
  const canUseEcdsa = canReinstall || hostedEcdsa || canDiscover;
  const copy = useMessages("manage");
  const text = copy.live;
  const example = copy.practice;
  const [simulation] = useState(() =>
    practice ? practiceGateway ?? createPracticeGateway(Date.now, manageExisting) : null,
  );
  function errorText(body: Record<string, unknown>, fallback: string) {
    return gatewayMessage(copy.gateway, body.messageKey, fallback);
  }
  const [initialized, setInitialized] = useState(false);
  const [token, setToken] = useState("");
  const [serverView, setServerView] = useState<View | null>(null);
  const [practiceReview, setPracticeReview] = useState<View | null>(null);
  const setupDetails = useRef<HTMLHeadingElement>(null);
  const singleCatalogHeading = useRef<HTMLHeadingElement>(null);
  const [pickedProtocol, setPickedProtocol] = useState(false);
  const [reviewingSetup, setReviewingSetup] = useState(false);
  const [additionalPage, setAdditionalPage] = useState<"installed" | "catalog" | "review">("installed");
  const [fileLabel, setFileLabel] = useState("");
  const [destination, setDestination] = useState<"connect" | "manage">(manageExisting || resumeSession ? "manage" : "connect");
  const [area, setArea] = useState<ManagementArea>("overview");
  const [practiceScreen, setPracticeScreen] = useState<number | null>(null);
  const [selectedMethod, selectMethod] = useState<SetupMethod>(
    "ikev2",
  );
  const [additionalMethod, setAdditionalMethod] = useState<SetupMethod>();
  const [suggestedReplacement, setSuggestedReplacement] = useState<SetupMethod>();
  const installed =
    serverView?.state === "installed" ||
    serverView?.state === "protocolInstalled";
  const view =
    practiceScreen === 0
      ? null
      : practiceScreen === 1
        ? practiceReview
        : serverView;
  const reviewOnly = practiceScreen === 1 && installed;

  function setView(next: View | null) {
    if (next?.state !== serverView?.state || !next) {
      setPickedProtocol(next?.state === "removed" && Boolean(next.replacementMethod));
      setReviewingSetup(false);
      setAdditionalPage("installed");
    }
    if (next?.state !== "protocolInstalled") setAdditionalMethod(undefined);
    if (next?.state === "removed" && serverView?.state !== "removed")
      selectMethod(next.replacementMethod ?? (next.reviewedIkeReuse ? "ikev2" : next.availableMethods?.[0] ?? "xray"));
    if (next?.state === "running" || next?.state === "protocolRunning") {
      setDestination("connect");
      setArea("overview");
    }
    setPracticeScreen(null);
    setServerView(next);
  }
  const [recovery, setRecovery] = useState<UbuntuRecoveryRecord | null>(null);
  const [nextServer, setNextServer] =
    useState<ReturnType<typeof readServerRecord>>(null);
  const [freshAfterRecovery, setFreshAfterRecovery] = useState(false);
  const openingExisting = manageExisting && !freshAfterRecovery;
  const manualOptions = openingExisting ? accessOptions : undefined;
  const openingRecovery = initialRecovery && !freshAfterRecovery;
  const [busy, setBusy] = useState(false);
  const [notice, setNotice] = useState("");
  const [diagnosis, setDiagnosis] = useState<ReturnType<typeof webSupportReport>>();
  const profileShare = useProfileShare(token, setNotice);
  const [lastReceipt, setLastReceipt] = useState<OperationReceipt>();
  const [hidePriorReceipt, setHidePriorReceipt] = useState(false);
  const sessionPassword = useRef("");
  const queue = useWorkerQueue(beta && !practice, "single");
  const waitingForWorker = queue.status.activity?.phase === "waiting";
  const [passwordEpoch, resetPasswordVisibility] = useState(0);
  const passwordRenewal = useSshPasswordRenewal(onPasswordVerified);
  const [renewedAccess, setRenewedAccess] = useState<RenewedAccess>();
  const navigationLocked = Boolean(busy || token || recovery || renewedAccess || view);
  useEffect(() => {
    const canLeave = installed && !busy && !recovery && !renewedAccess;
    onNavigationLockChange?.(navigationLocked && !canLeave, canLeave ? next => closeSession(next) : undefined);
  });
  useEffect(() => () => onNavigationLockChange?.(false), [onNavigationLockChange]);
  const { review: reviewHostKeys, dialog: hostKeyDialog } = useHostKeyReview();
  useEffect(() => setNotice(""), [text]);
  const locked = useRef(false);
  const workspace = useRef<HTMLElement>(null);
  const connectionForm = useRef<HTMLFormElement>(null);
  const recoveryFileInput = useRef<HTMLInputElement>(null);
  const focusedRecoveryInput = useRef(false);
  useEffect(() => {
    if (practice || !initialized || !connectionForm.current) return;
    if (nextServer) fillServerRecord(connectionForm.current, nextServer, "", sessionPassword.current);
    else if (savedSetup) fillServerRecord(connectionForm.current, savedSetup.entry.server, "", savedSetup.entry.password);
  }, [practice, initialized, nextServer, savedSetup]);
  const priorPhase = useRef<string | undefined>(undefined);

  function remember(value: string) {
    setToken(value);
    if (practice) return;
    if (beta) return rememberWorkspace("single", value);
    if (hosted) return;
    try {
      if (value) sessionStorage.setItem(sessionKey, value);
      else sessionStorage.removeItem(sessionKey);
    } catch {
      // The current page can keep the session in memory if storage is disabled.
    }
  }

  useEffect(() => {
    if (practice) {
      setInitialized(true);
      return;
    }
    if (beta && hostedReinstall) {
      try {
        const saved = sessionStorage.getItem(ubuntuRecoveryKey);
        if (saved) setRecovery(readUbuntuRecovery(JSON.parse(saved)));
      } catch {
        // A recovery file can be imported when storage is unavailable.
      }
    }
    if (resumeSession) {
      setToken(resumeSession);
      setServerView({ state: "restoring" });
      setInitialized(true);
      return;
    }
    if (hosted && hostedReinstall && !beta) {
      const controller = new AbortController();
      void (async () => {
        try {
          const response = await fetch(api, {
            method: "POST",
            headers: headers("", true, invite),
            body: JSON.stringify({ action: "ubuntuRecovery" }),
            cache: "no-store",
            signal: controller.signal,
          });
          if (!response.ok) throw new Error();
          const { recovery, server } = await response.json();
          if (!controller.signal.aborted) {
            setRecovery(readUbuntuRecovery(recovery));
            setNextServer(readServerRecord(server));
          }
        } catch {
          if (!controller.signal.aborted) setNotice(text.notices.inspectFailed);
        } finally {
          if (!controller.signal.aborted) setInitialized(true);
        }
      })();
      return () => controller.abort();
    }
    try {
      const existing = hosted ? null : sessionStorage.getItem(sessionKey);
      if (existing) {
        setToken(existing);
        setServerView({ state: "restoring" });
      }
      if (!hosted) {
        const saved = sessionStorage.getItem(ubuntuRecoveryKey);
        if (saved) setRecovery(readUbuntuRecovery(JSON.parse(saved)));
      }
    } catch {
      // Browser storage is optional.
    }
    setInitialized(true);
  }, [api, beta, hosted, hostedReinstall, invite, practice, resumeSession, text.notices.inspectFailed]);

  const phase = recovery ? "ubuntuRecovery" : view?.state;
  useEffect(() => {
    if (!openingRecovery && changeSetupType && initialized && !view && !recovery) {
      focusWorkspaceStep(workspace.current?.querySelector<HTMLElement>("h2"));
    }
  }, [changeSetupType, openingRecovery, initialized, recovery, view]);
  useEffect(() => {
    if (openingRecovery && initialized && !focusedRecoveryInput.current && recoveryFileInput.current) {
      recoveryFileInput.current.focus(); focusedRecoveryInput.current = true;
    }
  }, [openingRecovery, initialized]);
  useEffect(() => {
    if (phase !== priorPhase.current && phase !== "restoring") {
      focusWorkspaceStep(workspace.current?.querySelector<HTMLElement>("h2"));
    }
    priorPhase.current = phase;
  }, [phase]);
  useEffect(() => {
    if (
      !token ||
      busy ||
      !["restoring", "running", "removing", "protocolRunning"].includes(
        phase ?? "",
      )
    )
      return;
    const controller = new AbortController();
    let timer: ReturnType<typeof setTimeout>;
    async function refresh() {
      try {
        const protocol = phase === "protocolRunning";
        const response =
          simulation?.request({
            action: protocol ? "protocolStatus" : "status",
          }) ??
          (await fetch(api, {
            ...(protocol && {
              method: "POST",
              body: JSON.stringify({ action: "protocolStatus" }),
            }),
            headers: headers(token, protocol, invite),
            cache: "no-store",
            signal: controller.signal,
          }));
        if (controller.signal.aborted) return;
        if ([401, 404, 410].includes(response.status) || beta && response.status === 403) {
          if (beta) setLastReceipt(savedReceipt());
          remember("");
          setView(null);
          setNotice(text.notices.sessionEnded);
          return;
        }
        if (!response.ok) throw new Error();
        const next = readView(await responseBody(response, text), text);
        if (controller.signal.aborted) return;
        setView(next);
        setNotice("");
        if (["running", "removing", "protocolRunning"].includes(next.state))
          timer = setTimeout(refresh, simulation ? 400 : 2500);
      } catch {
        if (controller.signal.aborted) return;
        if (beta) setLastReceipt(savedReceipt());
        setView({ state: "unavailable" });
        setNotice(text.notices.statusUnknown);
      }
    }
    if (phase === "restoring") void refresh();
    else timer = setTimeout(refresh, simulation ? 400 : 2500);
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [api, beta, invite, phase, token, busy, text, simulation]);

  async function perform(
    task: () => Promise<void>,
    onError?: (message: string) => void,
  ) {
    if (locked.current) return;
    locked.current = true;
    setBusy(true);
    setNotice("");
    try {
      await task();
    } catch (error) {
      if (error instanceof WorkerQueueCancelled) return;
      const message =
        error instanceof Error && error.name !== "TypeError"
          ? error.message
          : text.notices.offline;
      if (onError) onError(message);
      else setNotice(message);
    } finally {
      locked.current = false;
      setBusy(false);
    }
  }

  async function post(payload: Record<string, unknown>, started?: () => void, activeToken = token) {
    if (simulation) return simulation.request(payload);
    if (beta && payload.action === "ubuntuResume") activeToken = "";
    const response = await queue.request(api, payload, {
      method: "POST",
      headers: {
        ...headers(activeToken, true, invite),
        ...(serverView?.state === "protocolInstalled" && serverView.method &&
          { "X-Rookstride-Vpn-Method": serverView.method }),
        ...(serverView?.state === "installed" && { "X-Rookstride-Vpn-Method": "ikev2" }),
      },
      body: JSON.stringify(payload),
      cache: "no-store",
    }, started);
    return response;
  }

  function inspect(event: FormEvent<HTMLFormElement>) {
    event.preventDefault();
    if (!initialized || locked.current) return;
    setDiagnosis(undefined);
    const form = event.currentTarget;
    const data = new FormData(form);
    resetPasswordVisibility((previous) => previous + 1);
    void perform(async () => {
      if (simulation) {
        const response = await post({
          action: "inspect",
          scenario: data.get("scenario") ?? "fresh",
          reopen: openingExisting,
        });
        const body = await responseBody(response, text);
        remember("");
        setPracticeReview(null);
        setView(null);
        if (!response.ok)
          throw new Error(errorText(body, text.notices.inspectFailed));
        const result = readView(body, text);
        if (result.state === "ready") setPracticeReview(result);
        selectMethod("ikev2");
        if (typeof body.session === "string") remember(body.session);
        setView(result);
        return;
      }
      const connection = readServerConnection(data);
      if (canDiscover && !connection.fingerprint) {
        if (!await reviewHostKeys([{ connection }], post)) return;
        pinServerConnection(form, connection);
      }
      const response = await passwordRenewal.check({ single: connection }, () =>
        post({ action: "inspect", ...connection, ...(onPairDetected && { detectPair: true }) }, connectionStarted), post);
      const password = typeof connection.password === "string" ? connection.password : "";
      connection.password = null;
      if (!response) return;
      const body = await responseBody(response, text);
      if (!response.ok) {
        setDiagnosis(webSupportReport("single", body.messageKey, undefined, undefined, undefined));
        throw new Error(errorText(body, text.notices.inspectFailed));
      }
      if (["unsupported", "occupied", "unavailable", "identityMismatch"].includes(String(body.state)))
        setDiagnosis(webSupportReport("single", body.state, undefined, undefined, undefined));
      if (onPairDetected && body.state === "pairDetected") {
        const record = readServerRecord(body.connection);
        const { role, peerAddress } = body;
        if (!record || (role !== "entry" && role !== "exit") || typeof peerAddress !== "string")
          throw new Error(text.notices.unreadable);
        onPairDetected({ role, peerAddress, connection: record, renewed: passwordRenewal.verifiedRoles.current.includes("single") }, password);
        return;
      }
      const next = readView(body, text);
      if (openingExisting && ["ready", "removed"].includes(next.state)) {
        if (typeof body.session === "string") await post({ action: "close" }, undefined, body.session);
        setNotice(copy.hosted.noExistingVpn);
        return;
      }
      if (
        [
          "ready",
          "installed",
          "removed",
          "protocolRunning",
          "protocolInstalled",
          "protocolFailed",
        ].includes(next.state) &&
        (typeof body.session !== "string" || !body.session)
      ) {
        throw new Error(text.notices.sessionMissing);
      }
      if (typeof body.session === "string") remember(body.session);
      if (beta && typeof body.session === "string") sessionPassword.current = password;
      if (beta && typeof body.session === "string" && next.connection && passwordRenewal.verifiedRoles.current.includes("single")) {
        setRenewedAccess({ setup: { label: savedSetup?.label || next.connection.address,
          entry: { server: next.connection, password } }, changed: ["single"] });
      }
      clearServerPassword(form, data);
      setHidePriorReceipt(true);
      setLastReceipt(undefined);
      selectMethod("ikev2");
      setView({ ...next, address: connection.address });
    });
  }

  function install(event: FormEvent<HTMLFormElement>, additional = false) {
    event.preventDefault();
    const form = event.currentTarget;
    const data = new FormData(form);
    const login = practice ? sampleOwner : String(data.get("login")).trim();
    if (!validLogin(login)) {
      setNotice(text.notices.invalidUsername);
      return;
    }
    const password = String(data.get("vpnPassword"));
    if (!practice && !validVpnPassword(password)) {
      setNotice(text.notices.invalidPassword);
      return;
    }
    void perform(
      async () => {
        let review: string | undefined;
        if (view?.state === "removed" || additional) {
          const plan = await post({ action: "protocolReview", method: "ikev2", login, ...(additional && { additional: true }) });
          const body = await responseBody(plan, text);
          if (!plan.ok || typeof body.review !== "string") {
            setNotice(errorText(body, text.notices.invalidFields));
            return;
          }
          review = body.review;
        }
        const response = await post({
          action: "install",
          login,
          ...(!practice && { vpnPassword: password }),
          ...(review && { review }),
          confirmed: practice || guided || data.get("confirmed") === "on",
        }, () => form.reset());
        if (practice) form.reset();
        const body = await responseBody(response, text);
        if (!response.ok) {
          if (
            response.status >= 400 &&
            response.status < 500 &&
            (additional || response.status !== 409)
          ) {
            setNotice(errorText(body, text.notices.invalidFields));
            if ([401, 404, 410].includes(response.status))
              setView({ state: "restoring" });
            return;
          }
          throw new Error(text.notices.unconfirmed);
        }
        setView(readView(body, text));
      },
      () => {
        setView({ state: "restoring" });
        setNotice(text.notices.checking);
      },
    );
  }

  function close() { closeSession(); }

  function closeSession(afterClose?: () => void) {
    void perform(async () => {
      if (token || simulation) {
        const response = await post({ action: "close" });
        if (!response.ok && ![401, 404, 410].includes(response.status)) {
          throw new Error(
            errorText(
              await responseBody(response, text),
              text.notices.closeFailed,
            ),
          );
        }
      }
      remember("");
      sessionPassword.current = "";
      setPracticeReview(null);
      setFileLabel("");
      selectMethod("ikev2");
      setView(null);
      if (!practice) setNotice(text.notices.closed);
      onCloseOwnerSetup?.();
      afterClose?.();
    });
  }

  function cancelPractice() {
    void perform(async () => {
      const response = await post({ action: "cancel" });
      const body = await responseBody(response, text);
      if (!response.ok)
        throw new Error(errorText(body, text.notices.closeFailed));
      setView(readView(body, text));
      setNotice(example.cancelled);
    });
  }

  function goToPracticeStep(step: number) {
    setNotice("");
    setPracticeScreen(step < 2 ? step : null);
  }

  async function profileData(file: Blob, login: string): Promise<BundleProfile> {
    const address = view?.connection?.address ?? view?.address;
    if (!address) throw new Error(text.notices.downloadFailed);
    const format = view?.method ?? "ikev2";
    const name = `rookstride-${login.replace(/[^A-Za-z0-9_-]/g, "_")}.${singleVpnCatalog[format].extension}`;
    return { content: await file.text(), format, name, address, login };
  }

  async function saveProfile(file: Blob, filename: string, login?: string, target: DeviceExportTarget = "native", password?: string) {
    if (!practice) {
      const address = view?.connection?.address ?? view?.address;
      const downloadName = beta && address ? profileDownloadFilename({
        address, login, label: fileLabel, method: view?.method ?? "ikev2",
        generation: view?.connection?.version === 2 ? view.connection.fingerprint : undefined,
      }) : filename;
      if (beta && login && (target !== "native" || password !== undefined)) {
        const profile = await profileData(file, login);
        if (target === "signIn") {
          if (!profileShare.showSignIn(profile, downloadName, password)) throw new Error(copy.workspace.managedPasswordUnavailable);
          return;
        }
        const output = deviceExport(profile, downloadName, target, password);
        if (!output) throw new Error(copy.workspace.managedPasswordUnavailable);
        if (target === "share" || target === "shareManaged") profileShare.prepare({ ...profile, content: output.content }, output.filename);
        else if (target === "copy") {
          try { await navigator.clipboard.writeText(output.content); }
          catch { throw new Error(copy.workspace.clipboardUnavailable); }
        } else {
          downloadWorkspaceFile(output.content, output.filename, "application/octet-stream");
        }
        return;
      }
      saveFile(file, downloadName);
      return;
    }
    const sample = JSON.parse(await file.text()) as {
      method: "ikev2" | SingleMethod;
      login: string;
      port?: number;
    };
    saveFile(
      new Blob([practiceProfile(sample.method, sample.login, sample.port) + "\n"], {
        type: "application/octet-stream",
      }),
      `sample-${filename}`,
    );
  }

  async function bundleProfile(file: Blob, _filename: string, login: string) {
    if (onBundleProfile) onBundleProfile(await profileData(file, login));
  }

  function download(login?: string, toBundle = false, target?: DeviceExportTarget, password?: string) {
    void perform(async () => {
      const method = practice ? view?.method : undefined;
      const response = await post({
        action: method ? "protocolProfile" : "profile",
        ...(login && { login }),
        ...((target === "managed" || target === "shareManaged" || (target === "signIn" && password === undefined)) && { includeVpnPassword: true }),
      });
      if (!response.ok)
        throw new Error(
          errorText(
            await responseBody(response, text),
            text.notices.downloadFailed,
          ),
        );
      if (
        !response.headers
          .get("content-type")
          ?.toLowerCase()
          .startsWith("application/octet-stream")
      ) {
        throw new Error(text.notices.invalidFile);
      }
      const extension = method
        ? singleProtocolCatalog[method].extension
        : "sswan";
      if (toBundle && login) {
        await bundleProfile(await response.blob(), "", login);
        return;
      }
      await saveProfile(
        await response.blob(),
        login ? `rookstride-${login}.${extension}` : `rookstride.${extension}`,
        login,
        target,
        password,
      );
      if (target !== "share" && target !== "shareManaged" && target !== "signIn")
        setNotice(target === "copy" ? copy.workspace.configurationCopied : text.notices.downloading);
    });
  }

  const exportDevice: DeviceDownload = (login, format, password) => download(login, false, format, password);

  function saveServer() {
    const connection = view?.connection;
    if (!connection) return;
    saveFile(
      new Blob([JSON.stringify(connection, null, 2) + "\n"], {
        type: "application/json",
      }),
      practice ? "practice-server.json" : beta
        ? serverDownloadFilename({ ...connection, label: fileLabel }) : "rookstride-server.json",
    );
    setNotice(text.notices.serverRecordSaved);
  }

  function openDestination(next: "connect" | "manage") {
    setDestination(next);
    if (next === "manage") setArea("overview");
    requestAnimationFrame(() => focusWorkspaceStep(workspace.current?.querySelector<HTMLElement>("h2")));
  }

  function rememberRecovery(record: UbuntuRecoveryRecord) {
    if (practice || hostedReinstall && !beta) {
      setRecovery(record);
      return;
    }
    try {
      sessionStorage.setItem(ubuntuRecoveryKey, JSON.stringify(record));
    } catch {
      throw new Error(copy.ubuntu.storage);
    }
    setRecovery(record);
  }

  function clearRecovery() {
    if (!practice && (!hostedReinstall || beta)) {
      try {
        sessionStorage.removeItem(ubuntuRecoveryKey);
      } catch {
        // Browser storage may be unavailable after the job was verified.
      }
    }
    setRecovery(null);
  }

  function openRecoveredSetup(
    server?: NonNullable<ReturnType<typeof readServerRecord>>,
    password = "",
  ) {
    if (beta && token) void post({ action: "close" }).catch(() => {});
    clearRecovery();
    if (server) forgetReceipt("ubuntuApply");
    setLastReceipt(undefined);
    setHidePriorReceipt(true);
    setNotice("");
    sessionPassword.current = password;
    setFreshAfterRecovery(!!server);
    if (server) setDestination("connect");
    remember("");
    setPracticeReview(null);
    selectMethod("ikev2");
    setNextServer(server ?? null);
    setView(null);
    if (server) onRecoveryFinished?.();
  }

  function importUbuntuRecovery(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (!file) return;
    void perform(async () => {
      const data = file.size <= 2048 ? await file.text() : "";
      let record;
      try {
        record = readUbuntuRecovery(JSON.parse(data));
      } catch {
        throw new Error(copy.ubuntu.invalidFile);
      }
      if (!record) throw new Error(copy.ubuntu.invalidFile);
      rememberRecovery(record);
    });
  }

  const applying = practice && typeof view?.progress === "number";
  const practiceStage =
    practiceScreen ??
    (view?.state === "ready" || view?.state === "removed" || applying
      ? 1
      : installed || view?.state === "removing"
        ? 2
        : 0);
  const methods: SingleMethod[] = view?.availableMethods ?? ["xray"];
  const installedMethods = view?.installedMethods ?? (view?.state === "installed" ? ["ikev2" as const]
    : view?.state === "protocolInstalled" && view.method ? [view.method] : []);
  const setupMethods: SetupMethod[] = view?.state === "removed" && !view.reviewedIkeReuse ? methods : ["ikev2", ...methods];
  const replacingMethods = view?.reviewedIkeReuse ? setupMethods : methods.filter((method) => method !== view?.method);
  const replacementChoice = additionalMethod &&
    protocolAvailability(additionalMethod)?.state === "replacement";

  function protocolAvailability(method: SetupMethod) {
    if (installedMethods.includes(method)) return { state: "installed" as const, text: copy.workspace.protocolInstalled };
    if (method !== "ikev2" && !methods.includes(method)) return { state: "unavailable" as const, text: copy.workspace.protocolUnavailable };
    if (!view?.sideBySideIke && (method === "ikev2" || view?.state === "installed")) {
      return installedMethods.length === 1 && replacingMethods.includes(method)
        ? { state: "replacement" as const, text: copy.workspace.protocolReplacement }
        : { state: "unavailable" as const, text: method === "ikev2"
          ? copy.workspace.ikeSeparateServerNote : copy.workspace.protocolUnavailable };
    }
  }
  const guided = beta;
  const installing = view?.state === "running" || view?.state === "protocolRunning";
  const step: WorkspaceStep = recovery ? "installation" : installed ? destination
    : installing ? "installation"
    : view?.state === "ready" || view?.state === "removed" ? (reviewingSetup ? "review" : "protocol") : "access";
  const showAccounts = !guided || destination === "connect" || area === "accounts";
  const showMaintenance = !guided || destination === "manage" && area === "maintenance";
  const showOverview = !guided || destination === "manage" && area === "overview";
  const toolArea = guided ? area : "all";
  const visibleReceipt = lastReceipt ?? (hidePriorReceipt ? undefined : resumeReceipt);

  function ikeSetupForm(additional = false) {
    return (
      <form method="post" onSubmit={(event) => install(event, additional)} autoComplete="off">
        {additional && <p>{copy.workspace.ikeAddNote}</p>}
        {guided ? (
          <details className={styles.scenario}>
            <summary>{copy.workspace.setupChanges}</summary>
            <ul className={styles.plan}>
              <li>{text.installPlan}</li><li>{text.portsPlan}</li><li>{text.accessPlan}</li>
            </ul>
          </details>
        ) : (
          <ul className={styles.plan}>
            <li>{text.installPlan}</li>
            <li>{text.portsPlan}</li>
            {!practice && <li>{text.accessPlan}</li>}
          </ul>
        )}
        <fieldset disabled={busy || reviewOnly}>
          {!practice && (
            <>
              <label>
                {guided ? copy.workspace.adminLogin : text.username}
                <input
                  name="login"
                  defaultValue={guided ? "admin" : undefined}
                  required
                  maxLength={64}
                  autoCapitalize="none"
                  spellCheck={false}
                />
              </label>
              <PasswordField label={text.password} name="vpnPassword" required maxLength={127}
                autoComplete="off" aria-describedby="vpn-password-help" generate />
              <p className={styles.hint} id="vpn-password-help">
                {text.passwordHint}
              </p>
              {!guided && <label className={styles.check}>
                <input type="checkbox" name="confirmed" required />
                {text.approve}
              </label>}
            </>
          )}
          <div className="button-row">
            <button type="submit" className="button primary">
              {busy && !waitingForWorker ? text.waiting : additional ? copy.workspace.ikeAddAction : text.install}
            </button>
          </div>
        </fieldset>
        {!additional && hosted && beta && hostedAssistant && !practice && token && view && ["ready", "removed"].includes(view.state) &&
          <AssistantSetupAccess mode="single" session={token} invite={invite} label={view.address || copy.hosted.single}
            disabled={busy || reviewOnly} needsPassword review={async data => {
              const response = await post({ action: "protocolReview", method: "ikev2", login: data.get("login") });
              if (!response.ok) throw new Error("review");
              return (await response.json()).review;
            }} />}
        <WorkerQueueStatus actions={additional || view?.state === "removed" ? ["protocolReview", "install"] : ["install"]} />
      </form>
    );
  }

  if (renewedAccess) return <section className={styles.workspace}>
    <VerifiedOwnerAccess access={renewedAccess} manage={installed} onSaved={onSaveOwnerSetup} proceed={() => setRenewedAccess(undefined)} />
  </section>;
  const content = (
    <section
      className={guided ? `${styles.workspace} ${styles.guidedWorkspace}` : styles.workspace}
      aria-label={text.label}
      ref={workspace}
      id={practice && !guided ? "practice" : undefined}
    >
      {guided && <WorkspaceGuide opening={openingExisting} step={step} installed={!recovery && installed} open={openDestination} title={installed ? undefined : openingExisting ? copy.studio.accessProgress : copy.workspace.singleSetup} />}
      <div className={guided ? styles.guideMain : undefined}>
      {hostKeyDialog}
      {passwordRenewal.dialog}
      {!manualOptions && changeSetupType && initialized && !token && !busy && !recovery && !view && (
        <button type="button" className={`button secondary ${styles.setupBack}`} onClick={changeSetupType}>
          <Icon name="back" />
          {backLabel ?? copy.hosted.backToSetup}
        </button>
      )}
      {practice && !guided && (
        <div className={styles.practiceGuide}>
          <p>{example.intro}</p>
          <div className={styles.practiceToolbar}>
            <nav aria-label={example.label} className="button-row">
              {example.steps.map((label, index) => (
                <button
                  key={label}
                  type="button"
                  className="button secondary"
                  aria-current={practiceStage === index ? "step" : undefined}
                  disabled={
                    busy ||
                    !!recovery ||
                    applying ||
                    view?.state === "removing" ||
                    (index === 1 && !practiceReview) ||
                    (index === 2 &&
                      !installed &&
                      serverView?.state !== "removed")
                  }
                  onClick={() => goToPracticeStep(index)}
                >
                  {label}
                </button>
              ))}
            </nav>
            <button
              className="button secondary"
              type="button"
              disabled={busy || !!recovery}
              onClick={close}
            >
              {example.restart}
            </button>
          </div>
        </div>
      )}
      {!initialized || phase === "restoring" ? (
        <p role="status">{text.restoring}</p>
      ) : recovery && canReinstall ? (
        <UbuntuRecoveryTools
          maintenanceAssistant={hosted && beta && hostedAssistant && !practice && token ? { invite, session: token,
            label: recovery.server.address } : undefined}
          key={recovery.job}
          busy={busy}
          post={post}
          perform={perform}
          recovery={recovery}
          practice={practice}
          initialPassword={sessionPassword.current}
          save={saveFile}
          openSetup={openRecoveredSetup}
        />
      ) : !view ? (
        <>
        {manualOptions && <fieldset disabled={busy}>{manualOptions}</fieldset>}
        <form
          ref={connectionForm}
          method="post"
          onSubmit={inspect}
          autoComplete="off"
        >
          {!manualOptions && <h2 tabIndex={-1}>{openingRecovery ? copy.studio.recovery : openingExisting ? copy.hosted.reopenServer : text.inspectTitle}</h2>}
          {visibleReceipt && <SavedOperationStatus receipt={visibleReceipt} />}
          {practice ? (
            <>
              <p>{example.sampleDetails}</p>
              {installed && <p>{example.checkStartsNew}</p>}
            </>
          ) : (
            <>
              <p>{openingExisting ? manualOptions ? copy.studio.enterSingle : copy.hosted.reopenIntro : beta ? copy.workspace.providerDetails
                : !hosted ? text.overview : hostedDiscovery ? text.flexibleOverview : text.hostedOverview}</p>
              {!canDiscover && <p>{text.inspectIntro}</p>}
            </>
          )}
          <fieldset disabled={busy}>
            {practice ? (
              <>
                <label>
                  {example.serverAddress}
                  <input value={previewAddress} readOnly dir="ltr" />
                </label>
                <div className={styles.addressRow}>
                  <label>
                    {example.serverLogin}
                    <input value="root" readOnly />
                  </label>
                  <label>
                    {example.serverPassword}
                    <input value={example.examplePassword} readOnly />
                  </label>
                </div>
                {!manageExisting && <details className={styles.scenario}>
                  <summary>{example.changeCondition}</summary>
                  <label>
                    {example.condition}
                    <select name="scenario" defaultValue="fresh">
                      {Object.entries(example.conditions).map(
                        ([value, label]) => (
                          <option key={value} value={value}>
                            {label}
                          </option>
                        ),
                      )}
                    </select>
                  </label>
                </details>}
              </>
            ) : (
              <ServerConnectionFields
                allowEcdsa={canUseEcdsa}
                allowDiscovery={canDiscover}
                passwordEpoch={passwordEpoch}
                initial={nextServer}
              />
            )}
            <button className="button primary" type="submit">
              {busy && !waitingForWorker ? text.checking : openingExisting ? copy.hosted.connectExisting : text.inspect}
            </button>
            {!practice && <details className={styles.scenario} open={openingRecovery || undefined}>
              <summary>{copy.studio.older}</summary>
              <SavedServerRecordInput form={connectionForm} allowEcdsa={canUseEcdsa}
                onImport={() => resetPasswordVisibility((previous) => previous + 1)} />
              {!manualOptions && onOpenPairRecord && <button className="button quiet" type="button" onClick={onOpenPairRecord}>
                {copy.hosted.connectionRecord.openPairEncrypted}
              </button>}
            {(!hosted || beta && hostedReinstall) && !practice && (
              <label>
                {copy.ubuntu.import}
                <input ref={recoveryFileInput}
                  type="file"
                  accept=".json,application/json"
                  onChange={importUbuntuRecovery}
                />
              </label>
            )}
            </details>}
          </fieldset>
          <WorkerQueueStatus actions={["discoverHostKey", "inspect", "renewSshPassword"]} />
        </form>
        </>
      ) : view.state === "ready" || view.state === "removed" ? (
        <div>
          <h2 ref={singleCatalogHeading} tabIndex={-1}>{guided
            ? reviewingSetup ? copy.workspace.steps.review : copy.workspace.chooseProtocolStep : text.review}</h2>
          <p>
            {view.address && <strong dir="ltr">{view.address} · </strong>}
            {view.state === "removed"
              ? practice ? example.removed : gatewayMessage(copy.gateway, "removed")
              : view.os ? formatMessage(text.ready, { os: view.os }) : text.readyWithoutOs}
          </p>
          {guided ? !reviewingSetup && <>
            <div className={guidedStyles.selection}>
              <div><small>{copy.workspace.selectedProtocol}</small>
                <strong>{pickedProtocol ? singleVpnCatalog[selectedMethod].name : copy.workspace.chooseBelow}</strong></div>
              <button type="button" className="button primary" disabled={busy || !pickedProtocol || !setupMethods.includes(selectedMethod)}
                onClick={() => { setReviewingSetup(true); requestAnimationFrame(() => focusWorkspaceStep(singleCatalogHeading.current)); }}>
                {copy.workspace.continueSetup}<Icon name="arrow" />
              </button>
            </div>
            <fieldset disabled={busy}>
              <ProtocolGrid label={copy.protocol.choose} name="single-protocol" chosen={pickedProtocol ? selectedMethod : undefined}
                methods={fullCatalog} display={(method) => singleVpnCatalog[method].name}
                availability={(method) => setupMethods.includes(method) ? undefined
                  : { state: "unavailable", text: copy.workspace.protocolUnavailable }}
                onChoose={(method) => { selectMethod(method); setPickedProtocol(true); }} />
            </fieldset>
          </> : (
            <label>
              {copy.protocol.choose}
              <select value={selectedMethod} disabled={busy}
                onChange={(event) => selectMethod(event.target.value as SetupMethod)}>
                {setupMethods.map((method) => (
                  <option key={method} value={method}>{singleVpnCatalog[method].name}</option>
                ))}
              </select>
            </label>
          )}
          {reviewOnly && <p>{example.reviewOnly}</p>}
          {(!guided || reviewingSetup) && <>
          {guided && <>
            <label>{copy.workspace.setupName}<input value={fileLabel} placeholder={view.address ?? copy.hosted.single}
              maxLength={48} onChange={(event) => setFileLabel(event.target.value)} disabled={busy} /></label>
            <div className={guidedStyles.protocolRow} id="guided-protocol-details">
              <span><strong>{singleVpnCatalog[selectedMethod].name}</strong><small>{copy.pair.protocolSummaries[selectedMethod]}</small></span>
              <button type="button" className="button secondary" disabled={busy} onClick={() => {
                setReviewingSetup(false);
                requestAnimationFrame(() => focusWorkspaceStep(singleCatalogHeading.current));
              }}><Icon name="pencil" />{copy.workspace.editProtocols}</button>
            </div>
          </>}
          {selectedMethod === "ikev2" ? (
            ikeSetupForm()
          ) : (
            <ProtocolTools
              key={selectedMethod}
              busy={busy || reviewOnly}
              post={post}
              perform={perform}
              installed={false}
              method={selectedMethod}
              assistantSetup={hosted && beta && hostedAssistant && !practice && token && view && ["ready", "removed"].includes(view.state)
                ? { invite, session: token, label: view.address || copy.hosted.single } : undefined}
              practice={practice}
              guided={guided}
              sampleOwner={practice ? sampleOwner : undefined}
              onInstall={(body) => setView(readView(body, text))}
              save={saveProfile}
            />
          )}
          </>}
          <button
            type="button"
            className="button quiet"
            disabled={busy}
            onClick={practice ? () => goToPracticeStep(0) : close}
          >
            {practice ? example.back : text.close}
          </button>
        </div>
      ) : (
        <div>
          <div className={guided && installed ? styles.workspaceTitle : undefined}>
            <div>
              {guided && installed && <p className={studio.setupKind}>{formatMessage(copy.studio.kind, { type: copy.hosted.single, section: copy.workspace.steps[destination] })}</p>}
              <h2 tabIndex={-1}>
                {guided && installed ? savedSetup?.label || fileLabel.trim() || view.address || copy.workspace.steps[destination]
                  : guided && installing ? copy.workspace.installationTitle
                  : practice && installed ? example.installed
                  : text.titles[view.state as keyof typeof text.titles]}
              </h2>
              {view.address && (
                <p className={styles.hint}>
                  {text.server} <strong dir="ltr">{view.address}</strong>
                </p>
              )}
            </div>
            {guided && installed && installedMethods.length > 0 && (
              <div className={styles.activeProtocol}>
                <label>
                  {copy.workspace.activeProtocol}
                  <select value={view.method ?? "ikev2"} disabled={busy} onChange={(event) => {
                    const method = event.target.value;
                    if (method === (view.method ?? "ikev2")) return;
                    void perform(async () => {
                      const response = await post({ action: "protocolSelect", method });
                      const body = await responseBody(response, text);
                      if (!response.ok) throw new Error(errorText(body, text.notices.unexpectedState));
                      setAdditionalMethod(undefined);
                      setAdditionalPage("installed");
                      setView(readView(body, text));
                    });
                  }}>
                    {installedMethods.map((method) => <option key={method} value={method}>{singleVpnCatalog[method].name}</option>)}
                  </select>
                </label>
                <WorkerQueueStatus actions={["protocolSelect"]} />
              </div>
            )}
          </div>
          {guided && installed && destination === "manage" && (
            <ManagementNav areas={["overview", "protocols", "accounts", "dns", "usage", "maintenance"]}
              current={area} open={(next) => {
                if (area !== next) setAdditionalPage("installed");
                setArea(next);
              }} />
          )}
          {guided && installed && destination === "manage" && area === "protocols" && installedMethods.length > 0 && (
            <section className={styles.managementPanel} aria-label={copy.workspace.areas.protocols}>
              {additionalPage === "installed" ? <>
                <h3 ref={setupDetails} tabIndex={-1}>{copy.workspace.installedProtocols}</h3>
                {installedMethods.map((method) => <div key={method} className={guidedStyles.protocolRow}>
                  <span><strong>{singleVpnCatalog[method].name}</strong><small>{copy.pair.protocolSummaries[method]}</small></span>
                  <ProtocolInformation method={method} title={singleVpnCatalog[method].name} row />
                </div>)}
                <button type="button" className={`button primary ${guidedStyles.back}`} disabled={busy} onClick={() => {
                  setAdditionalMethod(undefined);
                  setAdditionalPage("catalog");
                  requestAnimationFrame(() => showWorkspaceDetails(setupDetails.current));
                }}>{copy.workspace.addProtocol}</button>
              </> : <>
                <h3 ref={setupDetails} tabIndex={-1}>{additionalPage === "review" ? copy.workspace.steps.review : copy.workspace.addProtocol}</h3>
                <button className="button quiet" type="button" disabled={busy} onClick={() => {
                  setAdditionalPage(additionalPage === "review" ? "catalog" : "installed");
                  requestAnimationFrame(() => showWorkspaceDetails(setupDetails.current));
                }}><Icon name="back" />{additionalPage === "review" ? copy.workspace.editProtocols : copy.workspace.backToProtocols}</button>
              </>}
              {additionalPage === "catalog" && <>
                <p>{view.state === "installed" && !view.sideBySideIke
                  ? copy.workspace.nativeReplacementNote : copy.workspace.addProtocolNote}</p>
                <div className={guidedStyles.selection}>
                  <div><small>{copy.workspace.selectedProtocol}</small>
                    <strong>{additionalMethod ? singleVpnCatalog[additionalMethod].name : copy.workspace.chooseBelow}</strong></div>
                  {additionalMethod && replacementChoice ? (
                    <button type="button" className="button secondary" disabled={busy} onClick={() => {
                      setSuggestedReplacement(additionalMethod);
                      setArea("maintenance");
                      requestAnimationFrame(() => showWorkspaceDetails(workspace.current?.querySelector<HTMLElement>("#gateway-lifecycle") ?? null));
                    }}>{copy.lifecycle.reviewReplacement}</button>
                  ) : (
                    <button type="button" className="button primary" disabled={busy || !additionalMethod || Boolean(protocolAvailability(additionalMethod))}
                      onClick={() => { setAdditionalPage("review"); requestAnimationFrame(() => showWorkspaceDetails(setupDetails.current)); }}>
                      {copy.workspace.continueSetup}<Icon name="arrow" />
                    </button>
                  )}
                </div>
                <fieldset disabled={busy}>
                  <ProtocolGrid label={copy.protocol.choose} name="additional-protocol" chosen={additionalMethod}
                    methods={fullCatalog} display={(method) => singleVpnCatalog[method].name}
                    availability={protocolAvailability} onChoose={setAdditionalMethod} />
                </fieldset>
              </>}
              {additionalPage === "catalog" && additionalMethod && replacementChoice && (
                <p>{additionalMethod === "ikev2" ? copy.workspace.ikeReplacementNote : copy.workspace.nativeReplacementNote}</p>
              )}
              {additionalPage === "review" && additionalMethod && !protocolAvailability(additionalMethod) && (
                <>
                  <h3 id="guided-protocol-details" tabIndex={-1} className={styles.protocolDestination}>
                    {formatMessage(copy.workspace.setupDetails, { protocol: singleVpnCatalog[additionalMethod].name })}
                  </h3>
                  {additionalMethod === "ikev2" ? ikeSetupForm(true) : <ProtocolTools key={additionalMethod} busy={busy} post={post} perform={perform}
                    installed={false} guided additional method={additionalMethod} save={saveProfile}
                    onInstall={(body) => {
                      setAdditionalMethod(undefined);
                      setAdditionalPage("installed");
                      setView(readView(body, text));
                    }} />}
                </>
              )}
            </section>
          )}
          {installed && (showOverview || destination === "connect") && (
            <section className={guided ? styles.managementPanel : undefined}>
              {guided && <h3>{destination === "connect" ? copy.workspace.connectionProfile : copy.workspace.overviewTitle}</h3>}
              {guided && destination === "connect" && <p>{copy.workspace.profileIntro}</p>}
              <dl className={styles.vpnDetails} aria-label={example.vpnDetails}>
                <div>
                  <dt>{copy.protocol.choose}</dt>
                  <dd>{view.method ? singleProtocolCatalog[view.method].name : copy.protocol.ikev2}</dd>
                </div>
                {view.os && (
                  <div>
                    <dt>{example.operatingSystem}</dt>
                    <dd>{view.os}</dd>
                  </div>
                )}
              </dl>
            </section>
          )}
          {guided && installing ? (
            <InstallationProgress kind={view.state === "protocolRunning" ? "native" : "ikev2"}
              stages={view.state === "protocolRunning"
                ? [copy.workspace.stages.checked, ...Object.values(copy.workspace.protocolStages), copy.workspace.stages.profile]
                : Object.values(copy.workspace.stages)} current={view.installStage ?? 1}
              advanceDemo={simulation ? async finish => {
                const response = simulation.advanceInstall({ from: view.installStage ?? 1, finish });
                setView(readView(await response.json(), text));
              } : undefined} />
          ) : applying ? (
            <PracticeProgress view={view} busy={busy} cancel={cancelPractice} />
          ) : practice && installed && !guided ? (
            <div className={styles.practiceStatus}>
              <div className={styles.stageRook}>
                <RookCharacter action="share" />
              </div>
              <p role="status">{example.complete}</p>
            </div>
          ) : (!guided || !installed || showOverview || view.messageKey?.startsWith("additionalProtocol")) && (
            <p role="status">
              {practice && view.state === "removing"
                ? example.removing
                : gatewayMessage(
                      copy.gateway,
                      view.messageKey,
                      gatewayMessage(copy.gateway, view.state),
                    )}
            </p>
          )}
          {!guided && view.state === "installed" && (
            <p>{practice ? example.sampleProfile : text.profileHelp}</p>
          )}
          {practice && !guided && view.state === "protocolInstalled" && (
            <>
              <p>{example.sampleProfile}</p>
            </>
          )}
          {!guided && view.state === "protocolInstalled" && (
            <div className="button-row">
              {practice && (
                <button
                  type="button"
                  className="button primary"
                  disabled={busy}
                  onClick={() => download()}
                >
                  {example.download}
                </button>
              )}
              {!guided && view.connection && (
                <button
                  type="button"
                  className="button secondary"
                  disabled={busy}
                  onClick={saveServer}
                >
                  {text.saveServer}
                </button>
              )}
            </div>
          )}
          {!guided && view.state === "installed" && (
            <>
              <div className="button-row">
                <button
                  type="button"
                  className="button primary"
                  disabled={busy}
                  onClick={() => download()}
                >
                  {practice ? example.download : text.download}
                </button>
                {view.connection && (
                  <button
                    type="button"
                    className="button secondary"
                    aria-describedby="saved-server-record-help"
                    disabled={busy}
                    onClick={saveServer}
                  >
                    {text.saveServer}
                  </button>
                )}
              </div>
              {view.connection && (
                <p
                  id="saved-server-record-help"
                  className={styles.savedServerHint}
                >
                  {practice ? example.sampleRecord : text.savedServerHint}
                </p>
              )}
              <WorkerQueueStatus actions={["profile"]} intent="owner" />
              <ServerTools busy={busy} post={post} perform={perform} />
            </>
          )}
          {guided && installed && <div hidden={destination !== "manage" || !["overview", "dns", "usage", "maintenance"].includes(area)}>
            <ServerTools key={view.method ?? "ikev2"} busy={busy} post={post} perform={perform}
              nativeProtocol={view.state === "protocolInstalled"} reportMethod={view.method ?? "ikev2"}
              area={toolArea} visible={destination === "manage"} allowSessionControls={!practice} accountUsage
              dnsMethods={view.state === "protocolInstalled" ? installedMethods.filter(method => method !== "ikev2") : []} />
          </div>}
          {view.state === "installed" && (
            <div hidden={!showAccounts}>
              <ServerGuests busy={busy} post={post} perform={perform} download={download} practice={practice} guided={guided} visible={showAccounts} connectGuide={connectGuide} connectOnly={guided && destination === "connect"}
                addToBundle={onBundleProfile && ((login) => download(login, true))} exportDevice={beta && !practice ? exportDevice : undefined} />
            </div>
          )}
          {view.state === "unavailable" && (
            <>
            {lastReceipt && <SavedOperationStatus receipt={lastReceipt} />}
            <button
              type="button"
              className="button secondary"
              disabled={busy}
              onClick={() => {
                setNotice("");
                setView({ state: "restoring" });
              }}
            >
              {text.checkAgain}
            </button>
            </>
          )}
          {!practice &&
            !installing &&
            view.state !== "removing" &&
            view.state !== "unavailable" && (!installed || !guided) && (
              <div className="button-row">
                <button
                  type="button"
                  className="button secondary"
                  disabled={busy}
                  onClick={close}
                >
                  {token ? text.close : text.checkAnother}
                </button>
              </div>
            )}
        </div>
      )}
      {showOverview && hostedAssistant && hosted && token &&
        (view?.state === "installed" || view?.state === "protocolInstalled") && (
          <HostedAssistantAccess key={token + (view.method ?? "ikev2")} invite={invite} session={token} mode="single"
            installMethods={beta ? setupMethods.filter((id) => !protocolAvailability(id)) : []}
            method={view.method ?? "ikev2"} setupLabel={savedSetup?.label || view.address || copy.workspace.steps.manage} />
        )}
      {!recovery &&
        view &&
        (hosted ||
          view.state === "installed" ||
          view.state === "protocolInstalled") &&
        ["ready", "installed", "removed", "protocolInstalled"].includes(
          view.state,
        ) && (
          <div hidden={!showMaintenance}>
            <LifecycleTools
              maintenanceAssistant={hosted && beta && hostedAssistant && !practice && token ? { invite, session: token,
                label: view.address || copy.hosted.single, refresh: () => setView({ state: "restoring" }) } : undefined}
              key={`${view.method ?? "ikev2"}:${suggestedReplacement ?? ""}`}
              busy={busy}
              post={post}
              perform={perform}
              canRemove={installed}
              isSingleProtocol={view.state === "protocolInstalled"}
              currentMethod={view.method ?? "ikev2"}
              hasSiblingProtocols={installedMethods.length > 1}
              replacementMethods={installedMethods.length > 1 ? [] : replacingMethods}
              suggestedReplacement={suggestedReplacement}
              guided={guided && installed}
              compatibilityOnly={hosted && !hostedReinstall}
              onRemoval={(body) => setView(readView(body, text))}
            />
          </div>
        )}
      {(showMaintenance || view?.state === "occupied" || beta && view?.state === "ready") && canReinstall &&
        !recovery &&
        view?.connection &&
        !view.connection.sshUser &&
        [
          "ready",
          "installed",
          "removed",
          "protocolInstalled",
          "occupied",
        ].includes(view.state) && (
          <UbuntuReinstallTools
            maintenanceAssistant={hosted && beta && hostedAssistant && !practice && token ? { invite, session: token,
              label: view.address || copy.hosted.single, eligibility: view.state !== "occupied", saveRecovery: record => saveFile(
                new Blob([JSON.stringify(record, null, 2)], { type: "application/json" }), "rookstride-ubuntu-recovery.json") } : undefined}
            busy={busy}
            post={post}
            perform={perform}
            practice={practice}
            rememberRecovery={rememberRecovery}
            discardRejectedRecovery={clearRecovery}
          />
        )}
      {!recovery && guided && installed && showOverview && (
        <DownloadNames label={fileLabel} change={setFileLabel} />
      )}
      {!recovery && guided && installed && destination === "manage" && (area === "overview" || area === "maintenance") && view?.connection && (
        <section className={styles.managementPanel}>
          <h3>{copy.studio.accessRecovery}</h3>
          <p>{copy.studio.accessRecoveryHint}</p>
          {onSaveOwnerSetup || practice ? (
            <SaveOwnerWorkspace compact setups={[{
              label: fileLabel.trim() || savedSetup?.label || view.connection.address,
              entry: { server: view.connection, ...(practice ? { password: example.examplePassword } : sessionPassword.current && { password: sessionPassword.current }) },
            }]} onSaved={onSaveOwnerSetup && ((records) => records.forEach(onSaveOwnerSetup))} />
          ) : (
            <ServerRecordPanel>
              <button type="button" className="button primary" disabled={busy} onClick={saveServer}>
                <Icon name="download" />{copy.workspace.recordDownload}
              </button>
              <EncryptedServerRecordDownload server={view.connection} disabled={busy}
                filename={serverDownloadFilename({ ...view.connection, label: fileLabel, encrypted: true })} save={saveFile} />
            </ServerRecordPanel>
          )}
        </section>
      )}
      {!recovery && guided && installed && destination === "manage" && area === "maintenance" && (
        <div className={styles.maintenanceFooter}>
          <button type="button" className="button quiet" disabled={busy} onClick={close}>{copy.workspace.workspaceBack}</button>
        </div>
      )}
      {!recovery &&
        view &&
        view.state === "protocolInstalled" && (
          <div hidden={!showAccounts}>
            <ProtocolTools
              key={view.method ?? view.state}
              busy={busy}
              post={post}
              perform={perform}
              installed
              method={view.method ?? "xray"}
              practice={practice}
              guided={guided}
              visible={showAccounts}
              connectGuide={connectGuide}
              connectOnly={guided && destination === "connect"}
              sampleOwner={practice ? sampleOwner : undefined}
              onInstall={(body) => setView(readView(body, text))}
              save={saveProfile}
              bundle={onBundleProfile && bundleProfile}
            />
          </div>
        )}
      {!recovery && guided && installed && destination === "connect" && <div className={styles.continueToManage}>
        <button type="button" className="button secondary" disabled={busy} onClick={() => openDestination("manage")}>
          {copy.workspace.manageAction}
        </button>
      </div>}
      {guided && installed && showAccounts && <DownloadNames label={fileLabel} change={setFileLabel} />}
      {(showOverview || showMaintenance) && !recovery && token && view?.scopedAdministration &&
        view.state === "protocolInstalled" && (
          <ScopedAdministratorStatus
            assistant={hosted && beta && hostedAssistant && !practice ? { session: token, invite, label: view.address || copy.hosted.single } : undefined}
            key={`${token}:${view.method}`}
            protocol={view.method ? singleProtocolCatalog[view.method].name : ""}
            practice={practice}
            busy={busy}
            post={post}
            perform={perform}
            copy={copy.administrators}
          />
        )}
      {token && !hosted && !practice && !recovery && (
        <div className="button-row">
          <a
            className="button quiet"
            href="/manage/server"
            target="_blank"
            rel="noopener noreferrer"
          >
            {text.openAnother}
          </a>
        </div>
      )}
      <p aria-live="polite" role="status" className={styles.notice}>
        {notice}
      </p>
      {beta && diagnosis && <SupportReport report={diagnosis} />}
      </div>
    </section>
  );
  return <WorkerQueueContext.Provider value={queue.status}>{content}{profileShare.dialog}</WorkerQueueContext.Provider>;
}

function PracticeProgress({
  view,
  busy,
  cancel,
}: {
  view: View;
  busy: boolean;
  cancel: () => void;
}) {
  const { practice: text, protocol } = useMessages("manage");
  const current = view.progress ?? 0;
  const poses = ["look", "carry", "build", "build", "look"] as const;
  const method = view.method
    ? singleProtocolCatalog[view.method].name
    : protocol.ikev2;
  return (
    <div className={styles.practiceProgress}>
      <div className={styles.practiceStatus}>
        <div className={styles.stageRook}>
          <RookCharacter action={poses[current]} />
        </div>
        <p role="status">
          {formatMessage(text.progressCount, {
            step: current + 1,
            total: practiceProgressStages,
          })}
        </p>
      </div>
      <ol>
        {text.progress.map((label, index) => (
          <li key={label} aria-current={index === current ? "step" : undefined}>
            {formatMessage(label, {
              method,
              filter: view.method ? text.otherFilter : text.ikeFilter,
            })}
            <span>
              {index < current
                ? text.done
                : index === current
                  ? text.current
                  : text.pending}
            </span>
          </li>
        ))}
      </ol>
      <button
        className="button secondary"
        type="button"
        disabled={busy}
        onClick={cancel}
      >
        {text.cancel}
      </button>
    </div>
  );
}

function saveFile(file: Blob, filename: string) {
  const href = URL.createObjectURL(file);
  const anchor = document.createElement("a");
  anchor.href = href;
  anchor.download = filename;
  anchor.click();
  setTimeout(() => URL.revokeObjectURL(href), 1000);
}
