// Planning budgets per displayed checkpoint. Keep these aligned with the
// installation stages in the app. Package downloads and VPS speed vary.
const budgets = {
  ikev2: [[0, 1], [2, 30], [0, 2]],
  native: [[0, 1], [0, 1], [1, 15], [1, 8], [0, 3], [0, 1], [0, 2], [0, 1]],
  pair: [[0, 3], [2, 20], [0, 2], [2, 20], [0, 2], [0, 2], [0, 3], [0, 1], [0, 4]],
};

/** @param {keyof typeof budgets} kind @param {number} checkpoint */
export function remainingInstallMinutes(kind, checkpoint) {
  let low = 0;
  let high = 0;
  for (const [minimum, maximum] of budgets[kind].slice(checkpoint)) {
    low += minimum;
    high += maximum;
  }
  return { low: Math.max(1, low), high };
}
