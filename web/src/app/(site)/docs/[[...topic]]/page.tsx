import { resolve } from "node:path";
import { notFound } from "next/navigation";
import type { Host } from "@/components/agent-setup";
import { publicPageMetadata } from "@/lib/site-discovery";
import { publicSiteOrigin, webRuntimeRole } from "@/lib/web-runtime.mjs";
import { DocsReader, pages } from "../reader";

const hosts = new Map<string, Host>([
  ["codex", "Codex"], ["claude", "Claude Code"], ["cursor", "Cursor"],
  ["gemini", "Gemini CLI"], ["antigravity", "Antigravity"],
]);

type Props = {
  params: Promise<{ topic?: string[] }>;
  searchParams: Promise<{ client?: string | string[] }>;
};

async function getPage(params: Props["params"]) {
  const { topic } = await params;
  const page = pages.get(topic?.join("/") ?? "");
  if (!page) notFound();
  return page;
}

export async function generateMetadata({ params }: Props) {
  const page = await getPage(params);
  return publicPageMetadata(page.path ? `/docs/${page.path}` : "/docs", page.title, page.intro);
}

export default async function Docs({ params, searchParams }: Props) {
  const page = await getPage(params);
  const { client } = await searchParams;
  const initialHost = typeof client === "string" ? hosts.get(client) : undefined;
  const origin = publicSiteOrigin() ?? "https://rookstride.com";
  const root = webRuntimeRole() === "workstation" && process.env.ROOKSTRIDE_WEB_ROOT;
  const operator = root
    ? { nodePath: process.execPath, runnerPath: resolve(root, "scripts/mcp-gateway.mjs") }
    : { nodePath: "/path/to/node24", runnerPath: "/path/to/rookstride/web/scripts/mcp-gateway.mjs" };
  return <DocsReader page={page} initialHost={initialHost ?? "Codex"} previewUrl={new URL("/mcp", origin).href} operator={operator} />;
}
