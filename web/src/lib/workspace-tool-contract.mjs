// Written only by the hosted, grant-checked tool wrapper. The local connector
// accepts this marker only at the configured Rookstride origin.
export const workspaceToolMeta = { "rookstride.com/workspace-operation": 1 };
export const cancelWorkerTurnName = "cancel_waiting_worker_turn";
export const workerTurnPattern = /^[A-Za-z0-9_-]{32}$/;
export function isWorkspaceTool(tool) {
  return tool._meta?.["rookstride.com/workspace-operation"] === 1 &&
    (tool.name === cancelWorkerTurnName ||
      /^(?:vpn_|ubuntu_|pair_|(?:apply|rotate|prepare|check|start|revoke|repair|disconnect)_(?:browser_)?approved_)[a-z][a-z0-9_]{1,63}$/.test(tool.name));
}
