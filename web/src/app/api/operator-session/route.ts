import { hasOperatorSession } from "@/lib/operator-session";
import { isLoopbackRequest, webRuntimeRole } from "@/lib/web-runtime.mjs";

export const dynamic = "force-dynamic";

export async function GET(request: Request) {
  const headers = { "Cache-Control": "no-store" };
  if (
    webRuntimeRole() !== "private" ||
    !isLoopbackRequest(request.headers, request.method)
  ) {
    return new Response(null, { status: 404, headers });
  }

  if (await hasOperatorSession(request.headers)) {
    return new Response(null, { status: 204, headers });
  }

  const path = (request.headers.get("x-forwarded-uri") ?? "").split("?", 1)[0];
  const method = request.headers.get("x-forwarded-method");
  if (
    (method === "GET" || method === "HEAD") &&
    (path === "/admin" || path.startsWith("/admin/"))
  ) {
    const location = path === "/admin/operations"
      ? "/admin/login?redirect=%2Fadmin%2Foperations"
      : "/admin/login";
    return new Response(null, { status: 303, headers: { ...headers, Location: location } });
  }
  return new Response(null, { status: 401, headers });
}
