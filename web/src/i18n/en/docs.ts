import { androidRelease } from "../../lib/android-release.mjs";

const repository = androidRelease.repository;
const source = repository + "/blob/main";
const alpha14 = repository + "/blob/v0.4.0-alpha14";
const alpha7 = repository + "/blob/v0.4.0-alpha7";
const managedMcpUrl = "https://mcp.rookstride.com/mcp";

type Reference = { title: string; href: string };
export type DocDiagram = {
  title: string;
  nodes: { name: string; detail: string }[];
  connections: string[];
};
export type DocSection = {
  id: string;
  title: string;
  paragraphs?: string[];
  items?: string[];
  diagrams?: DocDiagram[];
  terms?: { term: string; meaning: string }[];
  example?: { label: string; code: string; after: string };
  links?: Reference[];
};
export type DocPage = {
  path: string;
  label: string;
  title: string;
  intro: string;
  sections: DocSection[];
};
const androidCode = alpha14 + "/android/overlay/java/org/strongswan/android/rookstride";
const pages: DocPage[] = [
  {
    path: "", label: "Start here", title: "Rookstride Docs",
    intro: "Set up a VPN on your own server, connect a device or let an AI assistant help manage access.",
    sections: [],
  },
  {
    path: "assistant", label: "Connect an AI assistant", title: "Connect an AI assistant using MCP",
    intro: "In your assistant, add a remote MCP server using Streamable HTTP. Choose an address below.",
    sections: [{
      id: "manage", title: "Manage your VPN",
      paragraphs: ["For a real server, choose a connection method that can reach a VPS you control."],
      terms: [
        { term: "From your computer", meaning: "In your assistant’s setup instructions, open the local operator section. Give the connector a private target file with your server details and verified SSH fingerprint. Your client starts the connector locally over stdio, so this method has no server URL." },
        { term: "From a hosted workspace", meaning: "Open your VPN in the web workspace. Under Overview, open Assistant access and choose Copy sign-in URL. Enter that address in your registered client and review the client, setup and permissions in the browser. A self-hosted workspace supplies its own sign-in address and client registration. For manual access, use Copy token access URL and enter the grant in the client’s private bearer-token setting." },
      ],
      links: [{ title: "Open the VPN workspace", href: "https://web.rookstride.com/" }, { title: "How MCP requests work", href: "/docs/mcp-architecture" }],
    }, {
      id: "codex-sign-in", title: "Sign in to your workspace with Codex",
      paragraphs: ["For Rookstride’s hosted workspace, add these settings to ~/.codex/config.toml. For a self-hosted workspace, use its sign-in URL, registered client ID and callback settings."],
      example: {
        label: "Codex configuration for workspace sign-in",
        code: `[mcp_servers.rookstride]\nurl = "${managedMcpUrl}"\n\n[mcp_servers.rookstride.oauth]\nclient_id = "rookstride-codex"\ncallback_port = 44165\ncallback_url = "http://127.0.0.1:44165/callback"`,
        after: "Run codex mcp login rookstride in Terminal. When your browser opens, choose the VPN setup you want the assistant to manage and approve the requested access. Return to Codex to list the tools your grant permits.",
      },
      links: [{ title: "Codex configuration reference", href: "https://developers.openai.com/codex/config-reference/" }],
    }, {
      id: "ask", title: "What to ask",
      terms: [
        { term: "Try the public example", meaning: "“Use Rookstride to inspect the example gateway. Tell me whether it contacted a server.” The example should report that it contacted no server." },
        { term: "Read a real setup", meaning: "“Which protocol is installed on the VPN I approved? Is DNS filtering enabled?” A workspace grant with read permission can return the available settings." },
        { term: "Give a guest access", meaning: "“Create the VPN user I just approved. Tell me where to download their profile.” Review the user and profile actions in the workspace, then collect the file under Assistant profile downloads." },
      ],
    }, {
      id: "help", title: "Troubleshoot the connection",
      terms: [
        { term: "My client only finds two tools", meaning: "That is the public example. For a real VPS, use the local operator or the connection details from an enabled workspace." },
        { term: "A web page opens when I click the example URL", meaning: "The address has a browser view for people and an HTTP transport for MCP clients. Enter the full address into your client’s MCP settings." },
        { term: "The client cannot sign in", meaning: "Use the exact workspace address, registered client ID and callback URL. Reconnect from the client if a grant expires. Keep tokens and VPS passwords out of prompts." },
      ],
    }],
  },
  {
    path: "web-architecture", label: "Web app workspace", title: "How the web app workspace works",
    intro: "The browser manages your VPN. When a device connects, its traffic travels through the Ubuntu server or servers you chose.",
    sections: [{
      id: "setup", title: "From the browser to Ubuntu",
      diagrams: [{
        title: "Management path · install a protocol",
        nodes: [
          { name: "Browser workspace", detail: "React and TypeScript collect your server details and installation choices." },
          { name: "Hosted service", detail: "Node.js checks the session, schedules the operation and returns progress." },
          { name: "Your Ubuntu VPS", detail: "The reviewed recipe configures the selected VPN service." },
        ],
        connections: ["HTTPS", "Pinned SSH"],
      }],
      terms: [
        { term: "1. Open the workspace", meaning: "Choose Single VPN, Double VPN or Manage an existing VPN. Verify your browser, then enter your VPS sign-in or open your encrypted owner-access file." },
        { term: "2. Verify the server", meaning: "Compare the SSH host-key fingerprint with the one from your hosting provider. The worker checks that identity before sending your credentials. Double VPN uses a separate pin for each VPS." },
        { term: "3. Approve and run the job", meaning: "Choose the protocol and review the affected server. A Node.js worker reserves the target, opens a pinned SSH connection and runs the reviewed gateway recipe. The browser shows the job’s reported checkpoints." },
        { term: "4. Connect a device", meaning: "Download a profile for the intended user and import it in a compatible VPN client. With Double VPN, traffic enters the first VPS and leaves through the exit. You can keep managing a different setup in your workspace." },
      ],
      links: [{ title: "Open the VPN workspace", href: "https://web.rookstride.com/" }, { title: "Device connection guides", href: "/connect" }],
    }, {
      id: "traffic", title: "Where connected traffic goes",
      diagrams: [{
        title: "Double VPN · device traffic",
        nodes: [
          { name: "Your device", detail: "A compatible client imports the profile." },
          { name: "Entry VPS", detail: "Accepts the device’s VPN connection." },
          { name: "Exit VPS", detail: "Forwards the connection to its destination." },
          { name: "Destination", detail: "Receives traffic from the exit." },
        ],
        connections: ["VPN tunnel", "VPN bridge", "Internet"],
      }],
      paragraphs: ["Single VPN uses one VPS for both entry and exit. In both routes the management session can close while the installed VPN continues to carry traffic."],
      links: [{ title: "Compare Single and Double VPN", href: "/how-it-works" }],
    }, {
      id: "storage", title: "Where your settings live",
      paragraphs: ["The VPS holds the installed VPN, accounts, routing and DNS settings. The worker uses a limited management session. The browser’s setup list belongs to the active tab. Save owner access to reopen a setup later or move it to Android."],
      links: [{ title: "Owner access and device files", href: "/docs/owner-access" }],
    }, {
      id: "reader", title: "Website, demo and service status",
      paragraphs: ["The public website serves guides, downloads and a practice workspace using example data. Editors publish approved articles from a separate CMS. Opening the demo lets you try a task before connecting the live workspace to a server."],
      links: [{ title: "Try the workspace demo", href: "/manage#practice" }, { title: "Service status", href: "/status" }],
    }, {
      id: "build", title: "How the website is built and served",
      diagrams: [{
        title: "Web release · from source to a visitor",
        nodes: [
          { name: "Web source", detail: "TypeScript, React components, CSS and a locked npm dependency tree." },
          { name: "Next.js build", detail: "Produces the standalone Node.js server, static assets and a release archive with a checksum." },
          { name: "Reader and CMS", detail: "Separate processes serve the public site and the private Payload editor." },
        ],
        connections: ["Build", "Deploy"],
      }],
      paragraphs: ["Cloudflare accepts public HTTPS connections. Caddy routes requests on the origin host. The control endpoints go to the hosted service, while the Next.js reader serves the website. Payload uses SQLite for editorial content."],
      links: [{ title: "Workspace components", href: source + "/web/src/components/guided-workspace.tsx" }, { title: "Web packages and framework versions", href: source + "/web/package.json" }, { title: "Release packaging", href: source + "/web/deploy/package-source.sh" }, { title: "Shared SSH worker", href: "/docs/ssh-worker" }],
    }],
  },
  {
    path: "mcp-architecture", label: "MCP connector", title: "How the MCP connector works",
    intro: "An AI assistant sends a named tool request to Rookstride. The hosted connector checks its permission and hands the approved operation to the same management service the web workspace uses.",
    sections: [{
      id: "paths", title: "Choose the connection path",
      terms: [
        { term: "Public example", meaning: "An MCP client sends an HTTPS request to the example service. The service returns sample capabilities or a sample inspection. The example performs no SSH connection." },
        { term: "Local operator", meaning: "The client launches Rookstride on your computer over stdio. The connector reads the private target file and uses your computer’s SSH route. Sensitive changes and exports require approval in a separate terminal." },
        { term: "Managed workspace", meaning: "A registered client signs in to an enabled workspace, or the owner gives it a scoped token. The owner chooses the setup and permissions. The workspace’s SSH worker handles eligible operations." },
      ],
      links: [{ title: "Find the settings for your AI client", href: "/docs/assistant" }],
    }, {
      id: "request", title: "Follow a workspace request",
      diagrams: [{
        title: "Managed MCP · control path",
        nodes: [
          { name: "AI assistant", detail: "Calls a named MCP tool using Streamable HTTP." },
          { name: "MCP connector", detail: "Node.js and the MCP SDK check the scoped grant and tool arguments." },
          { name: "Shared SSH worker", detail: "Runs the permitted operation for the selected setup." },
          { name: "Your VPS", detail: "Applies the gateway operation and returns its result." },
        ],
        connections: ["HTTPS", "Dispatch", "Pinned SSH"],
      }],
      items: [
        "The assistant discovers tools for the authorized setup and requests an operation, such as listing users or preparing a guest profile.",
        "The service checks the grant, its scope and any approval required for that operation. A change is bound to the reviewed target and parameters.",
        "The worker verifies the VPS host key and runs the corresponding management command over SSH. It reports the job’s result back to the client.",
        "The owner retrieves approved profile files in the browser. The assistant receives a delivery status. Your device later connects directly to the VPN gateway.",
      ],
    }, {
      id: "consent", title: "Where sign-in and consent happen",
      diagrams: [{
        title: "Workspace sign-in for a registered client",
        nodes: [
          { name: "MCP client", detail: "Discovers the protected resource at mcp.rookstride.com/mcp." },
          { name: "Owner’s browser", detail: "The web.rookstride.com workspace identifies the requesting client, setup and permissions." },
          { name: "MCP client", detail: "Exchanges the authorization code and its PKCE verifier for scoped access." },
        ],
        connections: ["Sign in", "Approved callback"],
      }],
      paragraphs: ["The hosted JavaScript service loads the OAuth and MCP handlers alongside the browser operation handlers. The worker release packages these server modules with the npm lockfile specifying the MCP SDK version. The SSH job runs in a child process. An approved device profile goes back to the owner’s browser. The assistant receives the delivery status."],
      links: [{ title: "OAuth and resource discovery", href: source + "/web/src/lib/hosted-mcp-oauth.mjs" }, { title: "Assistant tools and grants", href: source + "/web/src/lib/pilot-assistant.mjs" }, { title: "Local stdio connector", href: source + "/web/scripts/mcp-gateway.mjs" }, { title: "Worker release pipeline", href: "/docs/ssh-worker#release" }],
    }, {
      id: "access", title: "End access",
      paragraphs: ["Choose Revoke assistant access in the workspace to end the assistant’s grant. To disconnect a guest from the VPN, revoke that guest separately under Users and profiles."],
      links: [{ title: "Owner access and device files", href: "/docs/owner-access" }, { title: "VPN workspace", href: "https://web.rookstride.com/" }],
    }],
  },
  {
    path: "ssh-worker", label: "Hosted SSH worker", title: "How the hosted SSH worker runs a job",
    intro: "A browser action and an approved MCP tool call can both ask the hosted service to run the same gateway operation. The SSH worker opens the management connection to your server.",
    sections: [{
      id: "dispatch", title: "From approval to a gateway job",
      diagrams: [{
        title: "Example · create a VPN user",
        nodes: [
          { name: "Approved request", detail: "The browser session or assistant grant identifies the setup and requested user." },
          { name: "Gateway service", detail: "JavaScript validates the request, reserves the target and starts a Node.js child worker." },
          { name: "SSH worker", detail: "The ssh2 library verifies the server’s approved host key and authenticates." },
          { name: "Ubuntu gateway", detail: "The Python adapter runs the reviewed operation on the VPS." },
        ],
        connections: ["Validate", "Dispatch job", "Pinned SSH"],
      }],
      paragraphs: ["The operation determines which gateway recipe runs. Installation and management use reviewed Python and shell code. Structured inputs identify the protocol, user and target. If the presented SSH key changes, authentication stops."],
    }, {
      id: "results", title: "Progress, identity and results",
      terms: [
        { term: "During setup", meaning: "The browser can follow job checkpoints. For a pair, the entry and exit have independent identities. The deployment checks the exit route and DNS before activating forwarding." },
        { term: "After setup", meaning: "Services, accounts, firewall rules and supported DNS filtering live on the VPS. Closing the worker session leaves the installed VPN running." },
        { term: "During recovery", meaning: "Removing a managed protocol acts on its configuration. An eligible whole-OS reinstall has its own erase review, planned replacement SSH identity and verification after restart." },
      ],
      links: [{ title: "Hosting service entry point", href: source + "/web/scripts/hosted-pilot.mjs" }, { title: "Gateway service and dispatch", href: source + "/web/src/lib/gateway-service.mjs" }, { title: "Worker process", href: source + "/web/scripts/gateway-worker.mjs" }, { title: "Pinned SSH transport", href: source + "/web/scripts/gateway-ssh.mjs" }, { title: "Ubuntu adapter", href: source + "/web/scripts/gateway_remote.py" }],
    }, {
      id: "release", title: "How the hosted worker is released",
      diagrams: [{
        title: "Worker release · source to running service",
        nodes: [
          { name: "Reviewed revision", detail: "JavaScript service and MCP modules, the npm lockfile and versioned gateway recipes." },
          { name: "Release archive", detail: "The package records the source revision and a SHA-256 checksum. Runtime dependencies come from the lockfile." },
          { name: "Hosted runtime", detail: "A dedicated systemd service runs Node.js. Eligible jobs launch SSH workers on demand." },
        ],
        connections: ["Package", "Activate"],
      }],
      links: [{ title: "Worker dependencies", href: source + "/web/package.json" }, { title: "Service and SSH architecture", href: source + "/docs/WEB-ARCHITECTURE.md" }],
    }],
  },
  {
    path: "android-architecture", label: "Android app", title: "How the Android app works",
    intro: "Rookstride on Android has two jobs. It can administer a VPS directly over SSH, and it can carry this device’s traffic through a selected VPN connection.",
    sections: [{
      id: "management", title: "Manage servers from Android",
      diagrams: [{
        title: "Management path · Android to Ubuntu",
        nodes: [
          { name: "Servers screen", detail: "Java controllers read the selected setup from the device vault. Android Keystore protects its encryption key." },
          { name: "Android SSH client", detail: "JSch verifies the server fingerprint. SSH and SFTP carry the reviewed operation and required files." },
          { name: "Your VPS", detail: "The gateway runs the job and returns progress, user details or the requested profile." },
        ],
        connections: ["Select a setup", "Direct SSH"],
      }],
      paragraphs: ["The Android app makes its own management connection from the phone or tablet. The encrypted .rookaccess file lets you reopen the same setup on Web or Android."],
      links: [{ title: "Android SSH client", href: androidCode + "/Ssh.java" }, { title: "Encrypted vault", href: androidCode + "/Vault.java" }, { title: "Owner access and device files", href: "/docs/owner-access" }],
    }, {
      id: "traffic", title: "Connect this device",
      diagrams: [{
        title: "Traffic path · when you tap Connect",
        nodes: [
          { name: "Selected apps", detail: "Android applies the device’s per-app routing policy." },
          { name: "VPN service", detail: "Android VpnService provides a virtual network interface to the selected embedded engine." },
          { name: "VPN gateway", detail: "The entry receives the tunnel. A Double VPN continues through its exit VPS." },
        ],
        connections: ["IP packets", "VPN tunnel"],
      }],
      paragraphs: ["The profile selects the protocol engine. Examples include strongSwan for IKEv2, AmneziaWG’s Go backend and OpenVPN 3 Core through a native JNI bridge. Connecting the device and choosing apps for the tunnel are Android actions."],
      links: [{ title: "Android VPN service", href: androidCode + "/engine/EngineVpnService.java" }, { title: "Embedded engines by protocol", href: alpha14 + "/docs/EMBEDDED-ENGINES.md" }],
    }, {
      id: "build", title: "How the Android release is built",
      diagrams: [{
        title: "Android build · from pinned inputs to APK",
        nodes: [
          { name: "Pinned sources", detail: "Python prepares the Java overlay, resources, gateway recipes and upstream strongSwan sources." },
          { name: "Native engines", detail: "The Android NDK and Go toolchain build native components for the supported device architectures." },
          { name: "Android package", detail: "Gradle assembles the app. Release signing produces ARM64 and universal APKs with corresponding source." },
        ],
        connections: ["Prepare", "Package and sign"],
      }],
      paragraphs: ["The source package records upstream versions, build recipes and notices. Some dependencies, including Cronet libraries used by NaïveProxy, are pinned upstream binaries."],
      links: [{ title: "Android build guide", href: alpha14 + "/docs/BUILD.md" }, { title: "Build entry point", href: alpha14 + "/scripts/build-android.sh" }, { title: "Download the signed release", href: "/downloads" }, { title: "Manual for Android 0.4.0-alpha14", href: "/docs/android/0.4.0-alpha14" }],
    }],
  },
  {
    path: "owner-access", label: "Owner access and device files", title: "Choose the right VPN file",
    intro: "The file you share determines whether someone can manage a setup or connect a device.",
    sections: [{
      id: "owner", title: "Reopen a workspace with .rookaccess",
      paragraphs: ["Choose Save owner access, select the Single or Double VPN setups to include and set a passphrase. The encrypted file can contain server addresses, SSH identity pins and saved sign-in details. Keep the file and its passphrase under your control.",
        "On Android, go to Servers and choose Save owner access to export the file. To import on Android, choose Open owner access. In the web app, choose Manage an existing VPN and open the owner-access file."],
      links: [{ title: "Open the web workspace", href: "https://web.rookstride.com/" }],
    }, {
      id: "device", title: "Connect a device with a profile",
      terms: [
        { term: ".rookbundle", meaning: "A Rookstride connection bundle can carry one or several device profiles. Share the connections intended for that person. They can import them into the Android app." },
        { term: "Native VPN profile", meaning: "Choose the profile for a user and their VPN client, such as an OpenVPN .ovpn file or a strongSwan .sswan file. Treat the exported file as a sign-in credential." },
      ],
      links: [{ title: "Choose your device and VPN client", href: "/connect" }],
    }, {
      id: "recovery", title: "Recover a server operation",
      paragraphs: ["If a reinstall asks you to save its recovery record, keep that record for checking the same operation. It identifies the server and the expected SSH identity after reinstall. Restore the management session through the guided recovery screen."],
    }],
  },
  {
    path: "licensing", label: "Licenses and source", title: "Licenses and source",
    intro: "Find the terms for Rookstride’s original work, the gateway templates and the software distributed with each release.",
    sections: [{
      id: "project", title: "Rookstride code, documentation and artwork",
      paragraphs: ["Rookstride’s original Android administration code, server helpers, documentation and mascot are licensed under GPL-3.0-or-later. The combined Android application is distributed under GPL version 3 or later. Third-party components retain their own notices."],
      links: [{ title: "Project license", href: source + "/LICENSE" }, { title: "Copyright and third-party notices", href: source + "/NOTICE.md" }],
    }, {
      id: "components", title: "Gateway templates and dependencies",
      terms: [
        { term: "Single VPN and Two-Hop gateway scripts", meaning: "The bundled gateway templates retain their MIT license. AdGuard Home is installed separately on the server and uses GPL-3.0." },
        { term: "Android dependencies", meaning: "Embedded strongSwan retains GPL-2.0-or-later notices. OpenSSL uses Apache-2.0. The release’s source and notices list the VPN engines and their upstream terms." },
        { term: "Website assets", meaning: "Geist uses the SIL Open Font License 1.1. The site also carries notices for its icons and third-party assistant marks." },
      ],
      links: [{ title: "Single VPN license", href: source + "/gateway/LICENSE" }, { title: "Two-Hop VPN license", href: source + "/twohop/LICENSE" }, { title: "Geist font license", href: "/licenses/geist-OFL.txt" }, { title: "Icon license", href: "/licenses/lucide.txt" }, { title: "Assistant marks", href: "/licenses/assistant-marks.txt" }],
    }, {
      id: "matching-source", title: "Find the source matching an APK",
      paragraphs: ["Choose the same Android version as the installed package. Its release page links the APKs, corresponding source and checksums. Use the tagged notices when checking the terms for that version."],
      links: [{ title: "Browse documentation versions", href: "/docs/versions" }, { title: "All releases and source assets", href: repository + "/releases" }],
    }],
  },
  {
    path: "versions", label: "Documentation versions", title: "Documentation versions",
    intro: "Use the current guides for the hosted web workspace and MCP. For an Android installation, choose the version shown in the app.",
    sections: [{
      id: "web", title: "Web app workspace and MCP",
      paragraphs: ["The hosted services roll out independently of Android. The current guides describe the public example, the local operator and the management controls available in an enabled workspace."],
      links: [{ title: "Web app workspace", href: "/docs/web-architecture" }, { title: "Connect an AI assistant", href: "/docs/assistant" }, { title: "Service status", href: "/status" }],
    }, {
      id: "android", title: "Android manuals", links: [
        { title: "Android 0.4.0-alpha14", href: "/docs/android/0.4.0-alpha14" }, { title: "Android 0.4.0-alpha7", href: "/docs/android/0.4.0-alpha7" }, { title: "All tagged releases", href: repository + "/releases" },
      ],
    }],
  },
  {
    path: "android/0.4.0-alpha14", label: "Android 0.4.0-alpha14", title: "Android 0.4.0-alpha14",
    intro: "Version code 52 supports Android 8 and later. Use the ARM64 APK on a compatible phone or tablet. The universal APK also includes 32-bit ARM and x86_64.",
    sections: [{
      id: "workspace", title: "Connect and manage a setup",
      paragraphs: ["The VPNs screen shows the device connection. Open Servers to manage a setup independently. A Double VPN groups the entry and exit together. After replacing the exit, check the client connection and accept the replacement when it works."],
      links: [{ title: "Manual for this Android release", href: alpha14 + "/README.md" }],
    }, {
      id: "share", title: "Share a user’s profile",
      paragraphs: ["In Users and profiles, choose the VPN user and share their connection file. For a compatible IKEv2 setup, the strongSwan export can include the selected user’s current password. To move management access between devices, use Save owner access in Servers."],
      links: [{ title: "Server management at this release", href: alpha14 + "/docs/SERVER-MANAGEMENT.md" }],
    }, {
      id: "release", title: "Downloads, source and checks",
      links: [{ title: "Signed APKs and corresponding source", href: repository + "/releases/tag/v0.4.0-alpha14" }, { title: "Release tests", href: alpha14 + "/docs/TESTING.md" }, { title: "Notices at this version", href: alpha14 + "/NOTICE.md" }],
    }],
  },
  {
    path: "android/0.4.0-alpha7", label: "Android 0.4.0-alpha7", title: "Android 0.4.0-alpha7",
    intro: "This manual covers the signed Android prerelease with version code 45. Use its tagged documentation for the screens and controls installed on that device.",
    sections: [{
      id: "connection", title: "Open a saved route",
      paragraphs: ["The device connection shows its current state as the tunnel starts. An owner-access file can reopen a saved Double VPN with its entry and exit SSH fingerprints. Check both server identities before making changes and save the owner access again after managing the pair."],
      links: [{ title: "Manual for this Android release", href: alpha7 + "/README.md" }, { title: "Double VPN at this version", href: alpha7 + "/docs/PAIR-MODE.md" }],
    }, {
      id: "release", title: "Downloads, source and checks",
      paragraphs: ["The signed universal APK was tested as an in-place upgrade from alpha6 on Android 9. The release test reopened an existing AmneziaWG pair, observed traffic through its expected exit and saved owner access again."],
      links: [{ title: "Signed APKs and corresponding source", href: repository + "/releases/tag/v0.4.0-alpha7" }, { title: "Release tests", href: alpha7 + "/docs/TESTING.md" }, { title: "Notices at this version", href: alpha7 + "/NOTICE.md" }],
    }],
  },
];

export const docs = {
  managedMcpUrl,
  managedConnection: "Manage my own VPS",
  managedScope: "Sign in to the web workspace and approve access to your VPN.",
  tryExample: "Try the public example",
  exampleScope: "Explore read-only tools with sample data. No VPS or sign-in needed.",
  pages,
  title: "Docs",
  contents: "Browse docs",
  editions: "Choose documentation version",
  current: "Current guides",
  onThisPage: "On this page",
  assistantSetup: "Set up your assistant",
  groups: [
    { title: "Get started", paths: ["", "assistant", "owner-access"] },
    { title: "Architecture", paths: ["web-architecture", "mcp-architecture", "ssh-worker", "android-architecture"] },
    { title: "Reference", paths: ["licensing", "versions"] },
  ],
  homeGroups: [
    { title: "Use Rookstride", entries: [
      { path: "assistant", icon: "agent", detail: "Connect Codex, Claude Code, Grok Build (Cursor), Gemini CLI or Antigravity to the public example." },
      { path: "owner-access", icon: "download", detail: "Reopen your workspace, share a guest connection or recover a server operation." },
    ] },
    { title: "Understand the architecture", entries: [
      { path: "web-architecture", icon: "browser", detail: "Follow a browser action through the SSH worker to your own VPN server." },
      { path: "mcp-architecture", icon: "agent", detail: "See where an assistant gets its permissions and how a profile reaches its owner." },
      { path: "ssh-worker", icon: "server", detail: "Follow an approved job through host-key verification and a gateway recipe." },
      { path: "android-architecture", icon: "phone", detail: "Explore server management, device tunnels and the Android build." },
    ] },
    { title: "Source and releases", entries: [
      { path: "versions", icon: "book", detail: "Read the manual and test notes for the Android version you use." },
      { path: "licensing", icon: "info", detail: "Find component licenses, attribution and release-specific source." },
    ] },
  ],
  allDocs: "All documentation",
};
