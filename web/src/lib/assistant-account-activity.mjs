import { validLogin } from "./gateway-input.mjs";

const counter = (value) => Number.isSafeInteger(value) && value >= 0;

function accounts(rows) {
  if (!Array.isArray(rows) || rows.length > 257) throw new Error("usage");
  const names = new Set();
  return rows.map(({ login, upload, download }) => {
    if (!validLogin(login) || names.has(login) || !counter(upload) || !counter(download)) throw new Error("usage");
    names.add(login);
    return { login, upload, download };
  });
}

export async function reviewIkeSessions(load) {
  const { recording, sessions, limited } = await load();
  if (recording !== null && typeof recording !== "boolean" || typeof limited !== "boolean" ||
      sessions !== null && (!Array.isArray(sessions) || sessions.length > 32)) throw new Error("sessions");
  return { recording, limited, sessions: sessions?.map(({ id, review, login, age }) => {
    if (typeof id !== "string" || !/^\d{1,12}$/.test(id) || typeof review !== "string" ||
        !/^[a-f0-9]{64}$/.test(review) || !validLogin(login) || !counter(age)) throw new Error("session");
    return { id, review, login, age };
  }) ?? null };
}

export function prepareIkeChange(view, change) {
  if (change.operation === "sessionHistory") {
    if (view.recording !== change.before || change.after !== !change.before) throw new Error("stale");
  } else if (!view.sessions?.some(row => row.login === change.login && row.id === change.id && row.review === change.review)) {
    throw new Error("stale");
  }
  return change;
}

export function registerAccountActivity(tool, grant, post) {
  const change = grant.approvedChange;
  if (change && ["sessionHistory", "disconnectSession"].includes(change.operation)) {
    const history = change.operation === "sessionHistory";
    tool(history ? "apply_browser_approved_usage_history" : "disconnect_browser_approved_session",
      history ? "Apply the exact IKEv2 usage history setting approved in the browser." :
        "Disconnect the single IKEv2 connection selected in the browser.", false, async () => {
        if (grant.approvedChange !== change) throw new Error("approval");
        grant.approvedChange = undefined;
        const view = await reviewIkeSessions(() => post({ action: "ikeSessionList" }));
        prepareIkeChange(view, change);
        const report = await post(history ? { action: "ikeHistory", enabled: change.after, confirmed: true } :
          { action: "ikeDisconnect", id: change.id, review: change.review, confirmed: true });
        if (history ? report.enabled !== change.after : report.disconnected !== true) throw new Error("result");
        return history ? { recording: change.after } : { disconnected: true };
      });
  }
  if (!grant.activity) return;
  const pair = grant.mode === "pair";
  const ike = !pair && grant.method === "ikev2";
  tool("vpn_account_traffic", "Read current traffic estimates by VPN username and available IKEv2 monthly totals.", true, async () => {
    const report = pair ? await post({ action: "pairUsage" }) :
      (await post({ action: ike ? "usage" : "protocolUsage", byAccount: true })).usage;
    if (typeof report?.available !== "boolean") throw new Error("usage");
    const result = { available: report.available };
    if (report.available) {
      result.accounts = accounts(report.accounts);
      const scope = ike ? "active-sessions" : report.scope;
      if (!["interface", "active-sessions", "daemon"].includes(scope)) throw new Error("usage");
      result.scope = scope;
    }
    if (ike && Object.hasOwn(report, "monthly")) {
      if (report.monthly === null) result.monthly = null;
      else {
        const { month } = report.monthly;
        if (typeof month !== "string" || !/^\d{4}-(0[1-9]|1[0-2])$/.test(month)) throw new Error("history");
        result.monthly = { month, accounts: accounts(report.monthly.accounts) };
      }
    }
    return result;
  });
  if (ike) tool("vpn_active_sessions", "Read current IKEv2 VPN usernames and session ages, plus the history recording state.", true, async () => {
    const { recording, limited, sessions } = await post({ action: "ikeSessionList" });
    if ((recording !== null && typeof recording !== "boolean") || typeof limited !== "boolean" ||
        sessions !== null && (!Array.isArray(sessions) || sessions.length > 32)) throw new Error("sessions");
    return { recording, limited, sessions: sessions?.map(({ login, age }) => {
      if (!validLogin(login) || !counter(age)) throw new Error("sessions");
      return { login, ageSeconds: age };
    }) ?? null };
  });
}
