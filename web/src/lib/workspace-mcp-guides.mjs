import { connectionGuide } from "../i18n/en/connect.ts";
import { protocolDetails, protocolSummaries } from "../i18n/en/protocol-descriptions.mjs";
import { androidRelease } from "./android-release.mjs";
import { singleVpnCatalog } from "./gateway-input.mjs";

// These resources describe the product. Target-specific eligibility comes from
// the verified worker and may differ from the catalog.
export function registerWorkspaceGuides(server) {
  function guide(id, title, value) {
    const uri = "rookstride://guides/" + id;
    server.registerResource(id, uri, { title, mimeType: "application/json" }, () => ({
      contents: [{ uri, mimeType: "application/json", text: JSON.stringify(value) }],
    }));
  }
  guide("workspace", "Workspace access, recovery and help", {
    openOwnerAccess: "In Servers on Android, use Save owner access to export an encrypted .rookaccess file. In the browser, open Manage an existing VPN and choose Open owner-access file.",
    deviceProfiles: "Share a user's device profile or .rookbundle for VPN connectivity. Keep the owner file private.",
    signIn: "Start sign-in from your registered assistant. The owner selects a setup and approves its permissions in the workspace.",
    expiry: "If assistant access expires, open the saved setup and approve a new connection. Check the existing job before starting another.",
    demo: "https://rookstride.com/manage#practice", journal: "https://rookstride.com/journal",
    androidVersion: androidRelease.version, release: androidRelease.page,
    license: androidRelease.repository + "/blob/main/LICENSE",
  });
  guide("protocols", "VPN protocols and profile formats", Object.entries(singleVpnCatalog).map(
    ([method, item]) => ({ method, ...item, summary: protocolSummaries[method], details: protocolDetails[method] }),
  ));
  for (const device of connectionGuide.devices) {
    guide("connect-" + device.id, connectionGuide.title + " · " + device.title, {
      device: device.title, guide: "https://rookstride.com/connect?device=" + device.id,
      before: connectionGuide.profileHelp, methods: device.methods, verify: connectionGuide.checkBody,
    });
  }
}
