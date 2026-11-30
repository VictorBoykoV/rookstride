import { openBetaReceipts } from "./beta-receipts.mjs";

const [action, ticket, result, confirmed, ...extra] = process.argv.slice(2);
const list = action === "list" && !ticket;
const reconcile = action === "resolve" && ticket && ["completed", "failed"].includes(result) && confirmed === "--verified" && !extra.length;
if (!list && !reconcile) {
  console.error("Use beta-reconcile.mjs list or resolve <receipt> completed|failed --verified");
  process.exit(2);
}

let receipts;
try {
  receipts = openBetaReceipts(process.env.ROOKSTRIDE_BETA_RECEIPT_LEDGER);
  if (list) console.info(JSON.stringify(receipts.pending(), null, 2));
  else if (!receipts.reconcile(ticket, result)) {
    console.error("No matching interrupted operation to reconcile");
    process.exitCode = 1;
  }
} catch {
  console.error("Could not open the private receipt ledger. Stop the worker and use its account.");
  process.exitCode = 1;
} finally { receipts?.close(); }
