import { constants } from "node:fs";
import { open, type FileHandle } from "node:fs/promises";
import { isAbsolute } from "node:path";
import { hasOperatorSession } from "@/lib/operator-session";
import { isLoopbackRequest, webRuntimeRole } from "@/lib/web-runtime.mjs";

export const dynamic = "force-dynamic";

const headers = {
  "Cache-Control": "private, no-store",
  "Content-Type": "text/plain; charset=utf-8",
};

async function currentWorkerLog(path: string | undefined) {
  if (!path || !isAbsolute(path)) return;
  let file: FileHandle | undefined;
  try {
    file = await open(path, constants.O_RDONLY | constants.O_NOFOLLOW | constants.O_NONBLOCK);
    const info = await file.stat();
    const age = Date.now() - info.mtimeMs;
    if (
      info.isFile() && info.nlink <= 1 && !(info.mode & 0o027) &&
      info.size > 0 && age >= 0 && age <= 120_000
    ) {
      // Node and DOM typings differ for the same WHATWG stream.
      const stream = file.readableWebStream({ autoClose: true }) as unknown as ReadableStream;
      file = undefined;
      return stream;
    }
  } catch {
    return;
  } finally {
    await file?.close();
  }
}

export async function GET(request: Request) {
  if (webRuntimeRole() !== "private" || !isLoopbackRequest(request.headers, request.method)) {
    return new Response(null, { status: 404, headers });
  }
  if (!await hasOperatorSession(request.headers)) {
    return new Response(null, { status: 401, headers });
  }
  const log = await currentWorkerLog(process.env.ROOKSTRIDE_OPERATIONS_LOG_SNAPSHOT);
  if (!log) {
    return new Response("Worker log export is temporarily unavailable.", { status: 503, headers });
  }
  return new Response(log, {
    headers: { ...headers, "Content-Disposition": 'attachment; filename="rookstride-worker.log"' },
  });
}
