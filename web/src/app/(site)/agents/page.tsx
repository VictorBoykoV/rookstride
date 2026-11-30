import { getMessages } from "@/i18n/messages";
import { resolve } from "node:path";
import Link from "next/link";
import { AgentSetup, type Host } from "@/components/agent-setup";
import { publicSiteOrigin, webRuntimeRole } from "@/lib/web-runtime.mjs";
import { publicPageMetadata } from "@/lib/site-discovery";
const copy = getMessages("site").agents;

export const dynamic = "force-dynamic";
export function generateMetadata() {
  return publicPageMetadata("/agents", copy.metaTitle, copy.lead);
}
const hostNames = new Map<string, Host>([
  ["codex", "Codex"],
  ["claude", "Claude Code"],
  ["cursor", "Cursor"],
  ["gemini", "Gemini CLI"],
]);
export default async function Agents({
  searchParams,
}: {
  searchParams: Promise<{ client?: string | string[] }>;
}) {
  const { client } = await searchParams;
  const root = process.env.ROOKSTRIDE_WEB_ROOT;
  const localRoot = webRuntimeRole() === "workstation" ? root : undefined;
  const remoteOrigin = publicSiteOrigin();
  const operator = localRoot
    ? { nodePath: process.execPath, runnerPath: resolve(localRoot, "scripts/mcp-gateway.mjs") }
    : { nodePath: "/path/to/node24", runnerPath: "/path/to/rookstride/web/scripts/mcp-gateway.mjs" };
  const previewUrl = remoteOrigin ? new URL("/mcp", remoteOrigin).href : undefined;
  const initialHost =
    hostNames.get(typeof client === "string" ? client : "") || "Codex";
  return (
    <main className="page-width inner-page">
      <div className="page-intro">
        <Link className="back-link" href="/start">
          {copy.back}
        </Link>
        <h1>{copy.title}</h1>
        <p>{copy.lead}</p>
      </div>
      <AgentSetup operator={operator} previewUrl={previewUrl} initialHost={initialHost} />
      <div className="agent-notes">
        <section>
          <h2>{copy.operatorTitle}</h2>
          <p>{copy.operatorBody}</p>
          <details>
            <summary>{copy.details}</summary>
            <p>{copy.compatible}</p>
          </details>
        </section>
        <section>
          <h2>{copy.own}</h2>
          <p>{copy.chooseBody}</p>
          <Link className="text-link" href="/start">
            {copy.choose}
          </Link>
        </section>
      </div>
    </main>
  );
}
