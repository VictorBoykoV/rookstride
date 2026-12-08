import { androidRelease } from "../../lib/android-release.mjs";
import { connectionGuide } from "./connect";
import { docs } from "./docs";
import { formatMessage } from "../format";

const tagline = {
  headline: "Run a VPN {ownership}",
  accent: "you control.",
};

export const site = {
  docs,
  connect: connectionGuide,
  shell: {
    wordmark: "Rookstride",
    how: "How it works",
    journal: "Journal",
    articles: "Articles",
    webApp: "Web app",
    comics: "Comics",
    providers: "For providers",
    docs: "Docs",
    start: "Get started",
    tagline: formatMessage(tagline.headline, { ownership: tagline.accent }),
    browser: "Browser workspace",
    android: "Android app",
    agents: "AI-assistant tools",
    partner: "For VPS providers",
    status: "Service status",
    source: "Source code",
    homeLabel: "Rookstride home",
    mainNav: "Main navigation",
    footerNav: "Footer navigation",
  },
  layout: {
    skip: "Skip to content",
    pageTitle: "Rookstride – Build your own VPN",
    description:
      "Rent a server, set up your own VPN and choose who can use it. Explore Rookstride with Rook as your guide.",
  },
  status: {
    title: "Service status",
    lead: "Availability reported by Rookstride’s hosted services.",
    website: "Website",
    browser: "Browser VPN workspace",
    mcp: "Public MCP examples",
    android: "Android ARM64 download",
    available: "Available",
    unavailable: "Unavailable",
    unknown: "No recent report",
    operations: "Browser VPN operations",
    capacityLabel: "Work slots",
    simultaneousLimit: "Up to {limit} VPN operations at a time",
    idle: "No operations in progress",
    inProgress: "{running} in progress",
    wait: "Estimated wait",
    noEstimate: "No estimate yet",
    installations: "Verified VPN installs",
    noWait: "No wait",
    underMinute: "Under a minute",
    upTo: "Up to",
    minutes: "min",
    since: "Since",
    updated: "Last worker update",
    utcTime: "{time} UTC",
  },
  operations: {
    title: "Operations",
    refresh: "Refresh",
    exportLog: "Export worker log",
    stale: "Worker report is stale",
    capacityHealth: "Capacity and worker health",
    capacity: "{running} running · {limit} total",
    waiting: "Waiting requests",
    drafts: "Open drafts",
    offers: "Offered turns",
    reconciling: "Operations needing verification",
    traffic: "Requests in the last minute",
    failedAuth: "SSH failures in the last minute",
    uptime: "Worker uptime",
    memory: "Worker memory",
    countSince: "{count} since {date}",
    minutes: "{value} min",
    seconds: "{value} sec",
    milliseconds: "{value} ms",
    memorySize: "{value} MiB",
    timingTitle: "Job timings and outcomes",
    tableLabel: "Job timing table",
    phase: "Phase",
    operation: "Operation",
    samples: "Samples",
    average: "Average time",
    outcomes: {
      completed: "Completed",
      failed: "Failed",
      expired: "Expired",
      immediate: "Immediate",
      cancelled: "Cancelled",
    },
    phases: {
      browserCheck: "Browser verification",
      lobbyWait: "Lobby wait",
      draftEntry: "Server details",
      submittedWait: "Wait after submission",
      inspection: "Server inspection",
      review: "Setup review",
      installation: "Installation or maintenance",
      verification: "Result verification",
      resultRetrieval: "Result retrieval",
      authentication: "SSH authentication",
      request: "Worker requests",
    },
    kinds: {
      all: "All",
      single: "Single VPN",
      double: "Double VPN",
      management: "Management",
    },
    noTimed: "No timed operations have been reported yet.",
    notReported: "No worker report is available.",
  },
  demo: {
    action: "Try the VPN setup demo",
  },
  home: {
    metaTitle: "Rookstride – Build your own VPN",
    metaDescription:
      "Set up a VPN on an Ubuntu server you rent. Explore single-server VPN, two-server Double VPN, and DNS filtering for ads and trackers.",
    ...tagline,
    lead: "When a site is blocked on your network, a VPN can give you another way to reach it. Rook helps you set up your own VPN and share it with people you choose.",
    start: "Set up your VPN",
    options: "Choose how to set up your VPN",
    technology: "How Rookstride works",
    cost: "Rookstride is free and open source. You rent your server from a hosting provider and pay them directly.",
    bridgeAlt:
      "Rook and a traveler fasten a plank while a girl checks the bridge plan in her fieldbook. Across the water, a single path leads from the ruined timber crossing to the fairground.",
    meetRook: "Meet Rook",
    ownerTitle: "You’re in charge after setup.",
    ownerLead:
      "On supported gateways, you can look after the connection yourself. The tools available depend on your app and VPN method.",
    accessTitle: "Choose who can connect",
    accessBody:
      "Give a friend or family member their own access. Revoke it later without changing anyone else’s connection.",
    usageTitle: "See how much data you use",
    usageBody:
      "Check estimated traffic on your gateway when you’re deciding whether your server plan still fits.",
    filterTitle: "Filter out ads and trackers",
    filterBody:
      "Adjust AdGuard Home’s DNS filtering to block requests to known advertising and tracking domains.",
    journalTitle: "From the journal",
    articles: "All articles",
  },
  selfHosted: {
    title: "How Rookstride works",
    lead: "Rookstride is free, open-source software for setting up and managing a VPN on Ubuntu servers you rent. You pay your hosting provider for the servers and any bandwidth charges.",
    one: {
      title: "Single VPN on one server",
      body: "One server accepts the VPN connection from your device and sends its traffic to the internet. Websites see that server’s public IP address. On supported setups, AdGuard Home filters DNS on the same server.",
      details: "You rent, update, and troubleshoot one server. That makes Single VPN a straightforward choice for everyday browsing or sharing access. Set it up with the Android app or the Ubuntu scripts.",
      betaDetails: "You rent, update, and troubleshoot one server. Set up Single VPN in the browser beta, with the Android app, or using the Ubuntu scripts.",
    },
    two: {
      title: "Double VPN on two servers",
      body: "Your device connects to an entry server. An encrypted link carries traffic from the entry to a separate exit server. Websites see the exit’s public IP address. On supported pairs, DNS filtering runs at the exit.",
      details: "Two servers let you choose separate locations for the entry and exit. You manage both servers, and the link between them can add delay. Use the Android prerelease or the Ubuntu scripts for supported pairs.",
      betaDetails: "You manage two servers and can choose a separate location for each. The link between them can add delay. Use the browser beta, the Android prerelease or the Ubuntu scripts for supported pairs.",
    },
    comparison: {
      title: "Compare the two routes",
      jump: "Jump to comparison",
      columns: ["What to compare", "Single VPN", "Double VPN"],
      setupRow: "Setup",
      betaSetup: ["Browser beta, Android, Ubuntu scripts or the local MCP connector.",
        "Browser beta, Android prerelease, Ubuntu scripts or the local MCP connector for supported pairs."],
      rows: [
        [
          "Traffic path",
          "Device → VPN server → internet",
          "Device → entry server → exit server → internet",
        ],
        [
          "Public address",
          "Sites see the VPN server’s address.",
          "Sites see the exit server’s address.",
        ],
        [
          "Servers and cost",
          "One VPS and one hosting bill.",
          "Two separate VPSs and two hosting bills.",
        ],
        [
          "DNS filtering",
          "AdGuard Home runs on the VPN server when supported.",
          "AdGuard Home runs on the exit server when supported.",
        ],
        [
          "Speed and delay",
          "One VPN hop. Speed depends on your connection and the VPS.",
          "The extra hop can add latency. Both VPSs and their link affect speed.",
        ],
        [
          "During an outage",
          "The VPN needs one server to stay reachable.",
          "The VPN needs both servers and the link between them.",
        ],
        [
          "Setup",
          "Android, Ubuntu scripts or the local MCP connector.",
          "Android prerelease, Ubuntu scripts or the local MCP connector for supported pairs.",
        ],
        [
          "When to choose it",
          "You want fewer parts to manage and one hosting bill.",
          "You want separate locations for the entry and exit and can maintain both.",
        ],
      ],
    },
    browser: {
      title: "Set up or manage a VPN in your browser",
      body: "Set up Single VPN or Double VPN on servers you rent. The browser workspace is open to everyone. Verify your browser, then sign in to your VPS. You can also reopen an existing VPN to manage access and download device profiles.",
      action: "Open the web app",
    },
    filter: {
      title: "Fewer ads and trackers with DNS filtering",
      body: "Supported setups use AdGuard Home to block lookups for known advertising, tracking, and analytics domains. This can reduce requests to those services. Ads and trackers served from the same domain as the content may still appear.",
    },
    methods: {
      title: "Connection methods",
      body: "The local operator connector offers these ten methods for Single VPN. Choose a method your device can use, then import its profile with a compatible VPN app.",
      betaBody: "The browser beta and local operator connector offer these ten methods for Single VPN. Choose a method your device can use, then import its profile with a compatible VPN app.",
    },
    assistants: {
      title: "Manage your VPN with an AI assistant",
      body: "Connect your assistant to the local operator tool to inspect, install and manage a VPN on your server. The public MCP endpoint also has read-only examples.",
    },
    singleGuide: "Read the single-server setup guide",
    doubleGuide: "Get the two-server Ubuntu scripts",
    androidPairGuide: "Read the Android Double VPN guide",
    agentGuide: "Connect an assistant",
    source: "View the open-source code",
  },
  start: {
    eyebrow: "Get started",
    title: "Where would you like to set up your VPN?",
    lead: "Choose the tool that fits the way you work. You rent the server and keep its administrator sign-in.",
    telegram: "Telegram",
    telegramBody:
      "A Mini App for managing your VPN inside Telegram is planned.",
    planned: "Planned",
    rentalTitle: "Renting your first server?",
    rentalBody:
      "A virtual private server, or VPS, is a computer you rent online. You choose the provider and pay them directly.",
    prerequisite:
      "For browser setup, use a fresh Ubuntu 22.04, 24.04 or 26.04 LTS server with a public IPv4 address.",
    fingerprint:
      "Use the provider’s console to find its SSH fingerprint. Rookstride uses it to check that you’re signing in to the right server.",
    signIn:
      "Have the administrator sign-in ready. Check the release notes if you’re using the Android app.",
    seeRoute: "See how the connection works",
    metaTitle: "Choose how to start",
    browser: {
      name: "Web browser",
      description:
        "Run Rookstride on your computer to set up one fresh Ubuntu server. You can also practice managing access before you rent one.",
      action: "Open the browser app",
    },
    browserPractice: {
      name: "Web browser",
      description:
        "Try setup and guest access with a sample server. Hosted VPN setup is still in development.",
      action: "Open the VPN setup demo",
    },
    browserHosted: {
      name: "Web browser",
      description:
        "Set up or manage a VPN on a server approved for this workspace.",
      action: "Open the web app",
    },
    browserBeta: {
      name: "Rookstride web app",
      description: "Set up Single VPN or Double VPN on Ubuntu servers you rent, or reopen an existing VPN.",
      action: "Open the web app",
    },
    android: {
      name: "Android phone",
      description:
        "Install the app to set up a supported gateway, connect your phone and manage who can use the VPN.",
      action: "Get the Android app",
    },
    assistant: {
      name: "AI assistant",
      description:
        "Connect Codex, Claude Code, Cursor or Gemini CLI to the local tool for setting up and managing your own VPN.",
      action: "Connect an assistant",
    },
  },
  missing: {
    eyebrow: "A TURN WE HAVEN’T TAKEN",
    title: "This page isn’t here.",
    description: "The page may be unpublished or the address may have changed.",
    home: "Back to the start →",
  },
  download: {
    platform: "Android",
    title: "Manage your VPN from your phone.",
    lead: "Install Rookstride to set up a supported gateway and share VPN access with family and friends. Each release lists the servers and connection methods it supports.",
    apkTitle: "Get the Android app",
    apkBody:
      `Rookstride ${androidRelease.version} for Android 8 and later. Manage ten VPN methods, see both servers in a Double VPN, and share a device profile for a selected user.`,
    apkDownload: "Download ARM64 APK",
    apkGitHub: "Download ARM64 from GitHub",
    apkUniversal: "Universal APK on GitHub",
    releases: "Release notes and checksums",
    sourceTitle: "Explore the source",
    sourceBody:
      "Read the public code, review the setup scripts or contribute a change on GitHub.",
    source: "View source code",
    installTitle: "Installing an APK for the first time?",
    choose:
      "Choose ARM64 for most Android phones. Use the universal APK for supported 32-bit ARM or x86_64 devices.",
    apkOpen:
      "Open the downloaded file on your phone. If Android asks, allow the app you downloaded it with to install this APK.",
    finish:
      "Once installation finishes, open Rookstride from your apps. You can switch the installation permission off again in Android settings.",
    other: "See other ways to use Rookstride",
    metaTitle: "Android downloads",
  },
  provider: {
    eyebrow: "For VPS providers",
    title: "Give customers a VPN they can run themselves.",
    lead: "Your customers rent a server from you. With Rookstride, they can set up their VPN, give a friend access and remove it later, all from their phone. The software is free and open source.",
    pilot: "Plan a provider pilot",
    roles: "Who controls what?",
    customer: "The customer",
    customerRole:
      "Administers the VPN, chooses who can connect and keeps the server sign-in.",
    family: "Family and friends",
    familyRole:
      "Get their own VPN access. Only the owner needs the server administrator details.",
    host: "Your hosting team",
    hostRole:
      "Provides the server and handles hosting support, plan changes and billing.",
    afterTitle: "What happens after setup?",
    access:
      "When a family member needs access, the owner creates a separate connection for them. If that access ends, the owner can revoke it while everyone else keeps using the VPN.",
    controls:
      "From the app, the owner can also check traffic estimates and adjust AdGuard Home’s DNS filters to block known ad domains. Available controls depend on the VPN method and app release.",
    plan: "The customer keeps their hosting account. If their server or transfer allowance reaches its limit, they can choose a suitable plan with you.",
    route: "When a customer rents two servers",
    pilotTitle: "Start with one plan and a customer guide.",
    pilotBody:
      "A recommendation can be the whole partnership. Choose one server plan and a public Android release. A short pilot will tell your team whether a first-time customer can follow the guide on that combination.",
    releases: "Read the public release notes",
    connect: "Connect on a fresh rental",
    connectBody:
      "Have a tester set up a VPN and open a website through it using the instructions you would give a customer.",
    share: "Share access, then take it back",
    shareBody:
      "Connect a second device as a guest. Revoke the guest’s access and confirm the owner can still reconnect after a restart.",
    support: "Give customers a support path",
    supportBody:
      "Record the tested plan, operating system and app version. In the guide, say where to get help with the rental and where to report a VPN issue.",
    more: "Other interfaces and integrations",
    interfaces:
      "The personal browser app runs on the customer’s computer. It can set up one IKEv2 gateway with AdGuard Home and manage its guest accounts. Customers can practice the steps before renting a server. Assistants can inspect sample setups. A Telegram Mini App is planned.",
    double:
      "For two servers, test the entry and exit together, including reconnection, DNS and what happens if either goes offline. The Android development edition includes this setup.",
    marketplace:
      "If your team wants a first-boot installer or a marketplace listing, review how each customer gets unique keys, how the app takes over management, and who handles updates and recovery. These are options for a future integration.",
    metaDescription:
      "Give customers a way to set up, share and look after a VPN on the servers they rent from you. Explore a Rookstride provider pilot.",
  },
  pilot: {
    title: "Share the pilot with your team",
    lead: "Take the test steps and support questions to the people who look after your VPS plans.",
    copy: "Copy the pilot brief",
    read: "Read the pilot brief",
    brief:
      "Rookstride provider pilot\n\nPurpose\nHelp a customer set up and look after a personal VPN on an ordinary VPS rental. Rookstride is free, open-source software. The customer controls access, pays the hosting provider and can change plans there if their needs grow.\n\nFirst trial\nChoose one VPS plan and a public Android release. Ask a first-time user to set up the VPN using a short guide, connect a second device as a guest, revoke its access and reconnect as the owner after a restart. Test the traffic display and optional DNS ad filtering for the chosen VPN method.\n\nWhat to publish\nRecord the release, operating system and plan that passed the trial. Give customers the tested steps and a clear contact for hosting issues and VPN software issues. A recommendation and guide are enough to start.\n\nPossible follow-up\nTest a two-server route separately, including loss of the link between entry and exit. For a first-boot installer or marketplace listing, agree how to handle unique keys, app enrollment, updates and recovery before offering it to customers.\n\nRelease notes and source",
    copied: "Pilot brief copied.",
    failed: "Open “Read the pilot brief” to select and copy the text.",
  },
  journal: {
    title: "Rookstride journal",
    lead: "Project news, release notes and guides to running your own VPN.",
    empty: "The first article will appear here when it’s published.",
    sample: "Sample article",
    categories: { project: "Project notes", guides: "Guides" },
    metaTitle: "Journal",
  },
  article: {
    back: "← All journal articles",
  },
  comics: {
    title: "Rook’s comics",
    originTitle: "How Rook found his feet",
    originBody:
      "A librarian found a little red bird drawn in the margin of an old atlas, beside a route no one had finished. One stormy night, a drop of lantern oil fell on the page. A courier was stranded. The bird blinked, stepped onto the desk and went to help.",
    originEnd:
      "The librarian gave Rook a scarf and a satchel. On his travels he carries a map, listens to the people who know the roads, and leaves the traveler to choose which way to go.",
    read: "Read the chapter",
    back: "Back to Rook’s comics",
    lead: "Follow Rook beyond the workshop and into the worlds of his illustrated adventures.",
    empty: "No chapters here yet.",
    emptyBody:
      "Published chapters will appear in this library. In the meantime, you can read the project journal.",
    journal: "Read the journal",
    preview:
      "Chapter preview. The full strip will be available here when the reader opens.",
    lanternAlt: "Rook carrying a lantern and a satchel",
  },
  agents: {
    back: "← Other ways to get started",
    title: "Connect your AI assistant to Rookstride",
    lead: "The Model Context Protocol (MCP) lets your assistant use Rookstride tools from a conversation. Start with a sample server. You can try it before renting a VPS or sharing any credentials.",
    startExample: "Set up my assistant",
    goWorkspace: "I have a VPN to manage",
    terminalCaption: "Mac Terminal · Codex CLI",
    terminalNote: "Codex shows this address after you add the public example connection.",
    workspaceTitle: "Manage a VPN you own",
    workspaceLead: "Use a version of your assistant that supports MCP. You can manage a server today through the local operator. Hosted management also requires an enabled workspace and your permission for that VPN.",
    hostedTitle: "Through your web workspace",
    hostedAvailability: "Available in enabled workspaces",
    hostedSteps: [
      "Open your VPN setup in the browser and find Assistant access in Overview. During a fresh installation, look for Install with an assistant after reviewing the plan.",
      "If your client is registered, choose Copy sign-in URL. Paste the full address into its remote MCP settings and start sign-in there. In the browser, check the client name, the VPN and the requested permissions before approving.",
      "For manual setup, choose Copy token access URL and then Create assistant access. Paste the URL into the client’s remote MCP settings and the separate token into its private bearer-token field.",
    ],
    hostedNote: "The workspace shows the connection methods available for this setup. Browser sign-in requires a registered client ID and the exact callback address registered for that client.",
    workspaceAction: "Open the VPN workspace",
    localTitle: "On your own computer",
    localBody: "On macOS or Linux, your assistant can start the local Rookstride operator. Its settings point to a program and a private file for your VPS. This connection uses standard input and output (stdio), so there is no server URL to enter. You approve changes in a separate terminal.",
    localAction: "Local operator setup and settings",
    permissionsAlt: "Assistant access shows separate URLs and copy buttons for browser sign-in and token access.",
    permissionsCaption: "An enabled workspace before you grant access. The screenshot uses workspace.example. Copy the URL shown in your own workspace.",
    architectureTitle: "What happens when you ask",
    architectureLead: "Follow a guest profile request through an enabled web workspace.",
    architecture: [
      { title: "Your assistant", detail: "Calls a named MCP tool for the selected VPN." },
      { title: "Rookstride MCP", detail: "Checks the client’s grant and the exact change you approved." },
      { title: "Workspace worker", detail: "Queues the request and verifies the server’s SSH identity before signing in." },
      { title: "Your VPS", detail: "Applies the change and returns a result to the worker." },
    ],
    returnTitle: "Where the file goes",
    returnBody: "The assistant receives a delivery status. You download the private VPN profile in your workspace and import it on your device. With the local operator, approved exports go to a file on your computer.",
    promptsTitle: "Try it in your own words",
    prompts: [
      { label: "Public example", prompt: "Use Rookstride to inspect the fresh sample server. What did the example find, and did it contact a real VPS?", result: "Expect a simulated ready server. The result includes serverContacted: false." },
      { label: "Workspace with read access", prompt: "Which VPN protocol is installed on this setup, and which DNS filter is active?", result: "The assistant can read the status and filtering information covered by your grant." },
      { label: "Workspace with owner approval", prompt: "Help me give Maya access to this VPN and download her connection profile.", result: "Review the guest creation in the workspace. Authorize the profile separately, then collect it in the browser." },
    ],
    parityTitle: "Which tasks can I do?",
    parity: [
      { title: "Verified on a real Single VPN", body: "An MCP client installed IKEv2, then added OpenVPN, AmneziaWG 3.1, VLESS TCP/REALITY, VLESS XHTTP/REALITY, Hysteria 2, Outline, Shadowsocks, TrustTunnel and NaïveProxy one at a time. All ten produced matching guest credentials in the native file and .rookbundle. After each removal, the original IKEv2 setup passed its checks. The client also changed and restored DNS filtering." },
      { title: "Double VPN and maintenance", body: "The hosted candidate includes reviewed pair setup, member replacement and backup tools. These workflows have automated coverage. The full two-server journey still needs live qualification. Pair-member extra protocols, runtime upgrades and helper updates remain gaps." },
      { title: "On your device", body: "Turn on the tunnel in your VPN app. In separate emulator tests, the Rookstride Android app connected with IKEv2 and OpenVPN guest profiles. Another app saw the VPS’s public IPv4 address over HTTPS. Disconnecting OpenVPN returned traffic to the ordinary connection. Use Split tunneling on Android to choose which apps use the VPN." },
    ],
    helpTitle: "If you get stuck",
    help: [
      { title: "I see only two tools", body: "That is the public example connection. Ask for the fresh example to test it. For a real server, configure the local operator or use the URL from an enabled workspace." },
      { title: "Sign-in fails or my access expired", body: "Check which connection method you selected. Use the client registered with the workspace for browser sign-in, or create a fresh manual token for its matching URL. Review permissions again if the setup or task has changed." },
      { title: "I want to disconnect my assistant", body: "Choose Revoke assistant access in the workspace. An agent using that grant will lose access. For the public examples or local operator, remove the Rookstride connection from your client’s MCP settings." },
    ],
    own: "Other ways to set up a VPN",
    chooseBody:
      "Use the browser workspace or Android app if you prefer to manage the server yourself.",
    choose: "Choose how to start",
    details: "Development and compatibility details",
    compatible:
      "The connector uses local MCP over standard input and output and has passed MCP SDK tests. The setup follows each assistant’s documentation. Compatibility with each installed app still needs its own check.",
    metaTitle: "Connect your AI assistant to Rookstride",
    operatorTitle: "What your assistant can manage",
    operatorBody:
      "It supports ten Single VPN methods and can manage accounts, save profiles, and remove owned VPN components. Double VPN also supports encrypted recovery files. Reviewed Ubuntu rebuilds are available on eligible servers when enabled. Check the setup guide for supported routes and recovery options.",
  },
  mcpLanding: {
    title: "Rookstride’s public MCP examples",
    intro:
      "Add this address to an MCP-compatible assistant to try a sample server. The guide includes Codex, Claude Code, Cursor, Gemini CLI and Antigravity.",
    endpoint: "MCP server URL",
    setup: "Connect your assistant",
    practice: "The connector uses read-only practice examples.",
  },
  assistant: {
    choose: "Connect your assistant",
    lead: "Choose the app you use to try the public example.",
    publicUrl: "Public example URL",
    copyUrl: "Copy URL",
    copiedUrl: "Public example URL copied.",
    previewLead: {
      codex: "Open Terminal on your Mac and run the command below. It adds the example to your Codex settings.",
      claude: "In Terminal, open the project folder where you use Claude Code. This command adds the example for you in this folder.",
      cursor: "In your Cursor project, open or create .cursor/mcp.json. If it already has an mcpServers section, add just the rookstride-preview entry inside it.",
      gemini: "In Terminal, open the project folder where you use Gemini CLI. This command adds the example to that project’s .gemini/settings.json.",
      antigravity: "In the Antigravity IDE, open the agent panel’s … menu. Choose MCP Servers → Manage MCP Servers → View raw config. If mcpServers already exists, add just the rookstride-preview entry inside it.",
    },
    previewCheck: {
      codex: "Start a new Codex CLI session, enter /mcp and look for rookstride-preview.",
      claude: "Start Claude Code in the same folder. Enter /mcp and check that rookstride-preview is connected.",
      cursor: "Save the file and open MCP settings in Cursor. Enable rookstride-preview if prompted and check that its tools appear.",
      gemini: "Start Gemini CLI in the same folder, enter /mcp and look for rookstride-preview and its tools.",
      antigravity: "Save the configuration, return to Manage MCP Servers and refresh the list. Check that rookstride-preview has tools available.",
    },
    terminal: "Terminal command",
    terminalMissing: "Terminal says “command not found”",
    installGuide: "Install the {host} command-line app, then try again",
    previewConfig: "Public example configuration",
    copyCommand: "Copy command",
    copyConfig: "Copy configuration",
    previewTaskHeading: "Try it in your assistant",
    previewTask: "Use rookstride-preview. Call get_capabilities, then use inspect_example for the fresh server at the example address it returns. What would the installer check first?",
    previewTaskCopy: "Copy example prompt",
    previewTaskCopied: "Example prompt copied.",
    previewExpected: "A successful call describes an example Ubuntu server. The first step is to confirm the server identity.",
    advancedTitle: "Manage a real VPS with the local connector",
    previewCopied: "Public example connection details copied.",
    steps: "Show connection steps",
    connect: "Connect Rookstride to {host}.",
    localScope:
      "The connector runs on this computer and uses a private target file. Changes and profile exports require your approval in a separate terminal. Keep passwords out of chat and assistant settings.",
    selectMode: "Choose a VPN setup",
    single: "Single VPN",
    pair: "Double VPN",
    prepare: "{guide} from the reviewed public source on macOS or Linux. Install the dependencies and create the private target file with verified SSH fingerprints.",
    operatorGuide: "Prepare the local connector",
    open: "Open {file} in your {host} setup.",
    merge: "Replace the uppercase placeholders with absolute paths on your computer. Run node -p process.execPath with Node 24 to find the executable. The gateway script is scripts/mcp-gateway.mjs in the Rookstride web directory. Merge the settings with your existing configuration.",
    reload:
      "Reload your assistant’s MCP connections, then ask it to inspect the server.",
    settings: "Connection settings for {host}",
    copySettings: "Copy connection settings",
    docs: "Read the official {host} instructions",
    taskHeading: "Start with an inspection",
    copyTask: "Copy inspection task",
    draft: "Open a draft in Codex",
    draftHelp:
      "Opens the prompt in the Codex desktop app for you to review and send.",
    singleTask: "Use the rookstride-operator MCP server. Call list_methods and inspect_gateway. Summarize the server’s readiness and available methods. Before making any changes, describe the plan and wait for my approval in a separate terminal. Keep passwords and private profiles out of the conversation.",
    pairTask: "Use the rookstride-pair-operator MCP server. Ask which entry and exit methods and VPN login name I want, then use inspect_pair to check the route. Summarize readiness for both servers. Wait for my separate terminal approval before applying changes. Keep passwords and private profiles out of the conversation.",
    show: "Show setup for {host}",
    settingsLabel: "{host} connection settings",
    settingsCopied:
      "Connection settings for {host} copied. Review them before use.",
    taskCopied: "Inspection task copied.",
    copyFailed: "Copy was unavailable. Select the text and copy it manually.",

  },
};
