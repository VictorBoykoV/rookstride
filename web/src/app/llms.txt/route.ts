import { getMessages } from "@/i18n/messages";
import { hostedBetaOrigin, publicSiteOrigin } from "@/lib/web-runtime.mjs";
import { publicProjectLinks } from "@/lib/site-discovery";

const copy = getMessages("site").selfHosted;

export const dynamic = "force-dynamic";

export function GET() {
  const origin = publicSiteOrigin();
  if (!origin) return new Response(null, { status: 404 });
  const beta = hostedBetaOrigin();
  const link = (path: string) => new URL(path, origin).href;
  const lines = [
    "# Rookstride",
    "",
    `> ${copy.lead}`,
    "",
    `- ${copy.one.body}`,
    `- ${copy.two.body} ${beta ? copy.two.betaDetails : copy.two.details}`,
    `- ${copy.filter.body}`,
    `- ${copy.assistants.body}`,
    "",
    "## Setup and access",
    "",
    "- Rookstride is free, open-source software. The owner rents one server or two, chooses the protocols and approves installation. Reachability depends on the networks involved.",
    `- [Choose a setup tool](${link("/#setup-options")}). [Rent a server](${link("/rent-a-server")}) compares VPS plans, payment methods and locations. Confirm local eligibility and pricing with the host.`,
    `- [For VPS providers](${link("/providers")}) describes hosting partnerships. [Journal](${link("/journal")}) lists public articles. [Comics](${link("/comics")}) tells Rook’s story.`,
    "- Managed MCP uses https://mcp.rookstride.com/mcp with owner-approved access. For public practice, use the separate read-only endpoint below. Never ask for owner files, passwords or private profiles in chat.",
    "- For Double VPN, use the entry profile. Rookstride for Android opens .rookvpn files for Hysteria 2, Outline, Shadowsocks, TrustTunnel and NaïveProxy. Do not import those files into OpenVPN.",
    "",
    "## Public guides and downloads",
    "",
    `- [Rookstride Docs](${link("/docs")}): Documentation for owners and people connecting a device. [Versions and release guides](${link("/docs/versions")}).`,
    `- [Connect your AI assistant](${link("/docs/assistant")}): Choose an MCP connection and follow the instructions for your client. [MCP architecture](${link("/docs/mcp-architecture")}) explains the request path and owner approval.`,
    `- [Web app workspace architecture](${link("/docs/web-architecture")}): How the browser workspace and SSH worker manage a VPS. [Owner access](${link("/docs/owner-access")}) covers reopening a setup across devices.`,
    `- [Hosted SSH worker](${link("/docs/ssh-worker")}): Job dispatch, verified SSH identity, gateway recipes, and results for the browser and MCP.`,
    `- [Android architecture](${link("/docs/android-architecture")}): Direct server administration, device VPN routing, embedded engines and APK builds.`,
    `- [Licensing and source](${link("/docs/licensing")}): Project licenses, component notices and source for the Android release.`,
    `- [How Rookstride works](${link("/how-it-works")}): Single and Double VPN diagrams, a comparison of routing, cost, DNS and performance, and browser setup and management guidance.`,
    `- [Get started](${link("/start")}): Browser, Android and assistant options.`,
    ...(beta ? [`- [Public VPN workspace](${beta.href}): Set up or manage a VPN on an eligible Ubuntu server you control. Browser verification and VPS sign-in are required.`] : []),
    `- [Device connection guide](${link("/connect")}): VPN client downloads, profile imports and IKEv2 settings for Android, iPhone, macOS and Windows.`,
    `- [Android downloads](${link("/downloads")}): ARM64 APK from Rookstride or GitHub, plus a universal APK and release notes.`,
    `- [Assistant setup](${link("/agents")}): Connect an MCP client, try a sample prompt, or set up the local operator for your own server. The guide explains permissions in enabled workspaces, the SSH worker, and device profile delivery.`,
    `- [Public MCP example URL](${link("/mcp")}): Streamable HTTP sample tools with fixture data. Workspace management uses separate access granted by the owner.`,
    `- [Android prerelease and source](${publicProjectLinks.androidRelease})`,
    `- [Single VPN Ubuntu gateway](${publicProjectLinks.singleGateway})`,
    `- [Double VPN Ubuntu gateway](${publicProjectLinks.doubleGateway})`,
    "",
  ];
  return new Response(lines.join("\n"), {
    headers: { "Content-Type": "text/plain; charset=utf-8" },
  });
}
