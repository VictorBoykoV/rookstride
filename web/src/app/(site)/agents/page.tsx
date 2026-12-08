import { getMessages } from "@/i18n/messages";
import { resolve } from "node:path";
import Link from "next/link";
import { Icon } from "@/components/icons";
import { AgentSetup, PublicExampleAddress, type Host } from "@/components/agent-setup";
import { hostedBetaOrigin, publicSiteOrigin, webRuntimeRole } from "@/lib/web-runtime.mjs";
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
  ["antigravity", "Antigravity"],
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
  const previewUrl = new URL("/mcp", remoteOrigin ?? "https://rookstride.com").href;
  const initialHost =
    hostNames.get(typeof client === "string" ? client : "") || "Codex";
  return (
    <main className="page-width inner-page mcp-guide">
      <Link className="back-link" href="/start">{copy.back}</Link>
      <header className="guide-hero">
        <div>
          <h1>{copy.title}</h1>
          <p>{copy.lead}</p>
          <PublicExampleAddress url={previewUrl} />
          <div className="button-row">
            <a className="button primary" href="#assistant-setup">{copy.startExample}<Icon name="arrow" /></a>
            <a className="text-link" href="#workspace-access">{copy.goWorkspace}</a>
          </div>
        </div>
        <figure className="guide-terminal">
          <figcaption><Icon name="laptop" />{copy.terminalCaption}</figcaption>
          <pre dir="ltr"><code>{"$ codex mcp get rookstride-preview\n\n  enabled: true\n  transport: streamable_http\n  url: "}{previewUrl}</code></pre>
          <p>{copy.terminalNote}</p>
        </figure>
      </header>
      <AgentSetup operator={operator} previewUrl={previewUrl} initialHost={initialHost} />
      <section id="workspace-access" className="guide-section">
        <h2>{copy.workspaceTitle}</h2>
        <p className="guide-lead">{copy.workspaceLead}</p>
        <div className="guide-local">
          <Icon name="laptop" />
          <div><h3>{copy.localTitle}</h3><p>{copy.localBody}</p><a className="text-link" href="#local-operator">{copy.localAction}<Icon name="arrow" /></a></div>
        </div>
        <div className="guide-workspace">
          <div>
            <h3>{copy.hostedTitle}</h3>
            <p className="guide-availability">{copy.hostedAvailability}</p>
            <ol className="guide-steps">{copy.hostedSteps.map(step => <li key={step}>{step}</li>)}</ol>
            <p>{copy.hostedNote}</p>
            <Link className="text-link" href={hostedBetaOrigin()?.href ?? "https://web.rookstride.com/"}>{copy.workspaceAction}<Icon name="arrow" /></Link>
          </div>
          <figure className="guide-example">
            <img src="/brand/assistant-workspace-access.webp" width="768" height="483" loading="lazy" alt={copy.permissionsAlt} />
            <figcaption>{copy.permissionsCaption}</figcaption>
          </figure>
        </div>

      </section>
      <section className="guide-section" id="architecture">
        <h2>{copy.architectureTitle}</h2><p className="guide-lead">{copy.architectureLead}</p>
        <ol className="guide-flow">{copy.architecture.map((step, i) =>
          <li key={step.title}><Icon name={["agent", "browser", "filter", "server"][i]} /><h3>{step.title}</h3><p>{step.detail}</p></li>
        )}</ol>
        <div className="guide-return"><Icon name="download" /><div><strong>{copy.returnTitle}</strong><p>{copy.returnBody}</p></div></div>
      </section>
      <section className="guide-section" id="prompts">
        <h2>{copy.promptsTitle}</h2>
        <div className="guide-prompts">{copy.prompts.map(row =>
          <article key={row.label}><h3>{row.label}</h3><blockquote>{row.prompt}</blockquote><p>{row.result}</p></article>
        )}</div>
      </section>
      <section className="guide-section" id="capabilities">
        <h2>{copy.parityTitle}</h2>
        <dl className="guide-capabilities">{copy.parity.map(row =>
          <div key={row.title}><dt>{row.title}</dt><dd>{row.body}</dd></div>
        )}</dl>
      </section>
      <section className="guide-section" id="help">
        <h2>{copy.helpTitle}</h2>
        <div className="guide-faq">{copy.help.map(row =>
          <details key={row.title}><summary>{row.title}</summary><p>{row.body}</p></details>
        )}</div>
      </section>
    </main>
  );
}
