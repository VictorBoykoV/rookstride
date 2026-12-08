import { AsyncLocalStorage } from "node:async_hooks";
import { randomBytes } from "node:crypto";

const scope = new AsyncLocalStorage();

// Owner browser calls use the same worker adapter outside this context. Each
// assistant grant keeps its own handles; the underlying queue ticket stays private.
export function createAssistantQueueBridge() {
  const identity = Symbol();
  function current() {
    const call = scope.getStore();
    return call?.identity === identity ? call : undefined;
  }
  return {
    createControl() {
      const turns = new Map();
      const cancelledChanges = new Set();
      let latest;
      const view = record => ({ turn: record.id, tool: record.tool, state: record.state });
      return {
        allows(tool) { return !cancelledChanges.has(tool); },
        run(tool, readOnly, operation) {
          function check() {
            if (cancelledChanges.has(tool)) throw new Error("Cancelled owner approval");
          }
          check();
          function begin(cancel) {
            const record = { id: randomBytes(24).toString("base64url"), tool, readOnly, state: "waiting", cancel };
            latest = record;
            turns.set(record.id, record);
            if (turns.size > 32) turns.delete(turns.keys().next().value);
            return {
              dispatched() {
                record.state = "dispatched";
                delete record.cancel;
              },
              release() {
                if (record.state === "waiting") record.state = "expired";
                delete record.cancel;
              },
            };
          }
          return scope.run({ identity, begin, check }, operation);
        },
        status() {
          return latest ? view(latest) : { state: "none" };
        },
        cancel(id) {
          const record = turns.get(id);
          if (!record) return { state: "unknown" };
          if (record.cancel) {
            const state = record.cancel();
            if (state === "cancelled") {
              record.state = "cancelled";
              if (!record.readOnly) cancelledChanges.add(record.tool);
            } else record.state = state === "running" ? "dispatched" : "expired";
            delete record.cancel;
          }
          return view(record);
        },
      };
    },
    begin(cancel) {
      return current()?.begin(cancel);
    },
    check() { current()?.check(); },
  };
}
