import { solveChallenge, type Challenge } from "altcha-lib";
import { deriveKey } from "altcha-lib/algorithms/web/pbkdf2";

addEventListener("message", async (event: MessageEvent<Challenge>) => {
  try {
    const solution = await solveChallenge({
      challenge: event.data,
      deriveKey,
      timeout: 60_000,
    });
    postMessage(solution);
  } catch {
    postMessage(null);
  }
}, { once: true });
