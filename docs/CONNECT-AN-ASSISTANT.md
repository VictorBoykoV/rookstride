# Connect an AI assistant to Rookstride

MCP (Model Context Protocol) lets an assistant discover tools and call them when
you ask a question. The MCP server URL tells the assistant where to find
Rookstride’s tools. You enter your own VPS address later if you choose to
manage a real VPN. [Online connection guide](https://rookstride.com/docs/assistant) · [MCP architecture](https://rookstride.com/docs/mcp-architecture)

| What you want to do | Remote MCP URL (Streamable HTTP) | Access |
| --- | --- | --- |
| [Manage my own VPS](#manage-a-real-vpn) | `https://mcp.rookstride.com/mcp` | Sign in and approve access to your VPN setup in the web workspace. |
| [Try the public example](#try-the-public-example) | `https://rookstride.com/mcp` | Read-only examples with sample data. No VPS or sign-in needed. |

## Try the public example

**From your agent’s settings.** Add a remote MCP server named
`rookstride-preview`. Choose **HTTP** (also called **Streamable HTTP**) and
enter the full URL below. The example accepts requests without sign-in.
[Setup by assistant](https://rookstride.com/agents)

```text
https://rookstride.com/mcp
```

**From Codex CLI on a Mac.** You can also add the connection in Terminal. The
first command saves it in your Codex settings. The second lists your configured
connections. [Codex MCP documentation](https://developers.openai.com/codex/mcp/)

```sh
codex mcp add rookstride-preview --url https://rookstride.com/mcp
codex mcp list
```

**Make your first request.** Open a new chat after adding the server. Ask the
assistant to call a tool so you can verify it reached Rookstride.

> Use Rookstride’s `get_capabilities` tool. Which examples can I try?

The response includes `mode: "fixture"`, `serverContacted: false` and the
scenarios `fresh`, `existing`, `unreachable` and `changed-key`. Follow up
with a request about server identity.

> Inspect the changed-key example at 192.0.2.10. Explain why setup stops.

The expected state is `blocked`. The example represents a server that
presented a different SSH identity. On a real VPS, check the fingerprint with
your hosting provider before you approve a new identity.

## Manage a real VPN

**Connect Codex to Rookstride’s hosted workspace.** Add the following to
`~/.codex/config.toml`. The callback returns the sign-in to Codex on your
computer. [Codex configuration reference](https://developers.openai.com/codex/config-reference/)

```toml
[mcp_servers.rookstride]
url = "https://mcp.rookstride.com/mcp"

[mcp_servers.rookstride.oauth]
client_id = "rookstride-codex"
callback_port = 44165
callback_url = "http://127.0.0.1:44165/callback"
```

Run `codex mcp login rookstride`. In the browser, choose your VPN setup,
review the client and permissions, then approve access. Return to Codex
and ask which tools the grant permits. For a self-hosted workspace, use
the sign-in URL, client ID and callback registered for that installation.

**On your own Mac or Linux computer.** Select a **local command** or
**stdio** server in the assistant. Set the Node executable, Rookstride script
and private SSH target file using the [local operator instructions](../web/README.md#operate-one-real-vps-with-a-local-assistant).
Your assistant starts the connector on your computer. When you request a
change, open its generated review in a separate terminal. It identifies the
servers and action you are approving.

**In an enabled hosted workspace.** Open **Overview → Assistant access** for
the VPN to see the connection methods available for this setup. For a registered
OAuth client, choose **Copy sign-in URL** and paste that full address into the
client’s remote MCP settings. The client ID and exact callback URL must match
the registration for that workspace. Sign in through your assistant to open
Rookstride’s approval screen in a browser. Review the setup, client and
requested permissions.

For manual token access, choose **Copy token access URL** and paste it into
your client’s remote MCP settings. Choose **Create assistant access** in the
workspace and paste the token into your client’s private bearer-token field.

![Example Assistant access panel with separate URL fields and copy buttons for browser sign-in and token access](../web/public/brand/assistant-workspace-access.webp)

*Example workspace. The addresses shown use a sample domain. Copy the
address from your own enabled workspace.*

Enter the VPS credentials in the workspace. The worker checks the approved SSH
identity before authenticating. Keep the SSH password, owner-access file and
VPN profiles out of the chat.

### What to ask

| Task | Example request | What you should see |
| --- | --- | --- |
| Check a local setup | “Use `inspect_gateway` to check my configured server. Tell me whether I can install a VPN.” | The local connector checks the configured VPS over pinned SSH and reports the result. Double VPN uses `inspect_pair` for the two configured servers. |
| Read an enrolled workspace | “Which protocol is installed on the VPN I approved? Is DNS filtering enabled?” | With suitable read permission, the agent can report the selected protocol and the DNS settings the gateway exposes. |
| Add a guest | “Create the VPN user I just approved for this setup.” | Review the exact account in the workspace. The agent can apply that approved creation once. |
| Get a device connected | “Prepare the device profile for the guest I approved. Tell me where to download it.” | Approve the profile separately. The agent receives a download status. Open **Assistant profile downloads** in the workspace and download the file yourself. Import it in the compatible VPN app on the device. |
| End agent access | “I’m finished. Where can I revoke this assistant’s access?” | In the workspace, choose **Revoke assistant access**. Ending agent access leaves the VPN running. To remove a guest’s VPN access, revoke that guest separately. |

### How a hosted request reaches your VPS

```mermaid
flowchart TD
    User["You in the workspace"] -->|Approve a setup and permissions| MCP["Rookstride MCP service"]
    Agent["Your AI assistant"] -->|HTTPS tool call| MCP
    MCP -->|Authorized operation| Worker["Workspace SSH worker"]
    Worker -->|SSH with a verified host key| VPS["Your VPN server"]
    Worker -->|Status or result| MCP
    MCP -->|Scoped result| Agent
    Worker -->|Approved profile download| User
    Device["Your device's VPN client"] -->|VPN traffic| VPS
```

The MCP service checks the grant. The worker queues the requested operation
and runs the gateway’s management commands. The VPS holds the VPN accounts and settings.
Your device sends its VPN traffic to the gateway once you import a profile
and connect. In Double VPN, the traffic enters one VPS and leaves through
the second. [Architecture](WEB-ARCHITECTURE.md)

### Which features carry over?

A registered MCP client and the workspace SSH worker performed these
owner-approved tasks on a real VPS.

- **Install and manage protocols.** The client installed IKEv2, then added
  OpenVPN, AmneziaWG 3.1, VLESS TCP/REALITY, VLESS XHTTP/REALITY, Hysteria 2,
  Outline, Shadowsocks, TrustTunnel and NaïveProxy one at a time. After each
  test it removed the extra protocol and guest and verified the original
  IKEv2 services and accounts.
- **Give someone access.** For every protocol tested, the owner downloaded
  the guest’s native profile and a matching `.rookbundle`. The OpenVPN
  guest certificate was signed by the CA included in the file, and its private
  key matched. After an IKEv2 password change, both the strongSwan `.sswan`
  and the bundle contained the new guest password. The assistant received a
  delivery confirmation. The owner received the credentials.
- **Change DNS filtering.** The client applied Strong, then Strict, and
  restored Standard on IKEv2 and both VLESS setups. On VLESS XHTTP/REALITY
  it also switched AdGuard Home protection and restored its original setting.
  The owner’s browser and the assistant verified each change.

The signed Rookstride Android app connected with an IKEv2 guest profile on
one emulator and imported a fresh OpenVPN `.ovpn` through the file picker on
another. In each test, an independent app saw the VPS’s public IPv4 address
over HTTPS. In the OpenVPN test it also detected the Android VPN connection
and confirmed that disconnecting returned traffic to the ordinary connection.

The available tools depend on the connector, server, protocol and permissions.
Hosted Double VPN replacement and recovery have separate two-server acceptance
checks. Pair-member protocol additions and engine and helper upgrades still
require work in the hosted connector. **Connect** and **Split tunneling** on
Android control traffic on that device.

## If the connection looks wrong

- **The browser opens a page about MCP.** That is the browser view of the
  public endpoint. Enter the same full URL into the assistant’s MCP settings
  and try `get_capabilities`.
- **The assistant only offers two example tools.** You reached the public
  example. Choose the local operator to manage a VPS today, or use the
  connection details for a workspace where hosted management is enabled.
- **The agent can read reports but cannot create a guest.** Open the affected
  setup and approve that specific guest operation. Refresh the client’s tool list.
- **Sign-in is rejected, expires or returns to the wrong client.** Check that
  the client is registered for this exact workspace and callback address.
  Reconnect and review the new request in the owner workspace.
